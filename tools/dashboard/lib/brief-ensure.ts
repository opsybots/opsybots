// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { AccountContext } from "@/lib/aws/client";
import type { AgentView } from "@/lib/pillars";
import type { ViewSources } from "@/lib/view-sources";
import { buildBriefCore, briefSections, type BriefCore, type BriefInput } from "@/lib/brief-input";
import { composeReport, type ReportModel } from "@/lib/brief-compose";
import {
  generateBriefNarrative,
  narrativeDepsFor,
  type GeneratedNarrative,
} from "@/lib/brief-narrative";
import { liveReportArchive, type ReportArchive } from "@/lib/aws/report-archive";
import type { RankedAction } from "@/lib/brief-actions";
import { weekStartOf } from "@/lib/week";
import { logOpsError, OPS_EVENTS } from "@/lib/observability/ops-event";

export interface EnsureDeps {
  /** Resolves to the narrative AND the model that composed it. The model id is REPORTED rather
   *  than recomputed here, because narrativeDepsFor's own-Bedrock fallback runs a different model
   *  from the one ctx.region derives; recomputing archived a US-composed brief as an `eu.` one. */
  generate(input: BriefInput): Promise<GeneratedNarrative>;
  archive: Pick<ReportArchive, "getReport" | "putReport">;
}

// Takes ctx because the model call now runs on the CUSTOMER's Bedrock (see narrativeDepsFor).
// Default parameters may reference earlier ones, so `ensureReport`'s `deps = liveDeps(ctx)`
// resolves per call rather than being hoisted to a module-level singleton as it was.
function liveDeps(ctx: AccountContext): EnsureDeps {
  const narrative = narrativeDepsFor(ctx);
  return {
    generate: (input) => generateBriefNarrative(input, narrative),
    archive: liveReportArchive,
  };
}

const inFlightWarms = new Map<string, Promise<EnsureResult>>();

/**
 * Backoff for a report that keeps composing DEGRADED (narrative generation failed).
 *
 * Doubling from 30 minutes to a 12-hour ceiling: 30m, 1h, 2h, 4h, 8h, then 12h forever. A
 * transient Bedrock throttle self-heals within one extra half hour, while an account that fails
 * deterministically settles at two attempts a day instead of the ~144 an unbacked-off retry made
 * on the sweep's 10-minute cadence. The counter is per-dataVersion, so next week's data starts
 * over at 30 minutes regardless of how stuck the previous week got.
 */
export const DEGRADED_RETRY_BASE_MS = 30 * 60 * 1000;
export const DEGRADED_RETRY_MAX_MS = 12 * 60 * 60 * 1000;

/** Consecutive failures after which a degraded report is treated as stuck rather than blipping. */
export const DEGRADED_STUCK_ATTEMPTS = 3;

/**
 * How a caller wants a HEALTHY but superseded snapshot, and a DEGRADED one, treated.
 *
 * `dataVersion` hashes every agent's region run_ids, so ANY new run is a cache miss, including
 * a no-LLM agent like drift-watcher. With one agent on a daily schedule that is a full-tier read
 * plus a Bedrock call EVERY DAY, against a design that delivers the brief once a week. Only the last
 * of those is ever read.
 *
 * The two callers genuinely want different things, so these are parameters rather than constants:
 *
 * - the manual Regenerate (`lib/jobs/brief-regenerate.ts`) has a person waiting on the result
 *   and is bounded by one in-flight regeneration per account, so it refreshes a superseded
 *   snapshot AND retries a degraded one inside its backoff window
 *   (the reports read-only and Regenerate spec, D3);
 * - the background prewarm (`lib/brief-prewarm.ts`) exists to have a brief READY, not to track
 *   every scan, so it stops once the week's brief has been delivered or has settled, and always
 *   respects the backoff.
 *
 * `/reports` is NOT a caller any more: it reads the archive and never generates (spec 4.1).
 */
export interface EnsurePolicy {
  /** Regenerate a healthy snapshot whose dataVersion has been superseded. Default true. */
  refreshStale?: boolean;
  /**
   * Regenerate a DEGRADED snapshot even inside its backoff window. Default false. The attempt
   * still counts toward `degradedAttempts`, so `brief_degraded_stuck` fires at the same
   * threshold and the next automatic retry backs off further.
   */
  ignoreDegradedBackoff?: boolean;
}

/**
 * What ensureReportWithOutcome did. "cached": the archived snapshot was served without
 * generating (a fresh hit, a degraded report inside its backoff, or a superseded one under
 * `refreshStale: false`). Otherwise whether the generation that ran came out healthy.
 */
export type EnsureOutcome = "cached" | "regenerated" | "degraded";

export interface EnsureResult {
  model: ReportModel;
  outcome: EnsureOutcome;
  /**
   * False exactly when this call generated a brief and the archive write REJECTED (#657), so the
   * brief exists only in memory: nothing can show it, nothing can deliver it, and the next pass
   * finds no cached copy and pays to generate it again. True on every other path, including the
   * cache hits and the contexts that never persist (no account), where nothing failed.
   */
  persisted: boolean;
  /** The write error's NAME when `persisted` is false. Never its message, which can name a
   *  customer bucket. */
  writeErrorName?: string;
}

function generatedOutcome(model: ReportModel): EnsureOutcome {
  return model.degraded ? "degraded" : "regenerated";
}

/**
 * How long the prewarm keeps chasing dataVersion when nothing has been delivered.
 *
 * Delivery normally fires on the very next 10-minute tick after a healthy brief appears, so this
 * bound is only reached by an account nothing delivers for: a tenant with no email subscriber and
 * no Slack channel records nothing in `report_deliveries`, and without a backstop would refresh
 * forever. Two days is long enough that Monday's scans are all in.
 */
export const PREWARM_SETTLE_MS = 48 * 60 * 60 * 1000;

export function degradedRetryDelayMs(attempts: number | undefined): number {
  // attempts arrives from a parsed S3 document, so it can be absent or any JSON value. Clamp
  // rather than trust: a NaN would make every comparison below false and pin the report
  // degraded forever, which is the opposite of the self-healing this preserves.
  const n = Number.isFinite(attempts) ? Math.max(1, Math.floor(attempts as number)) : 1;
  return Math.min(DEGRADED_RETRY_BASE_MS * 2 ** Math.min(n - 1, 20), DEGRADED_RETRY_MAX_MS);
}

/**
 * Whether a degraded snapshot is out of its backoff window and may be regenerated.
 *
 * Fails toward regenerating: an unparseable stamp on either side means we cannot PROVE we are
 * inside a window, and being wrong in that direction costs one early retry, where being wrong in
 * the other freezes a customer's brief degraded until the data changes.
 */
export function degradedRetryDue(cached: ReportModel, nowIso: string): boolean {
  const last = Date.parse(cached.generatedAt);
  const now = Date.parse(nowIso);
  if (!Number.isFinite(last) || !Number.isFinite(now)) return true;
  return now - last >= degradedRetryDelayMs(cached.degradedAttempts);
}

/**
 * This week's report, generating it only if the archive has no fresh copy.
 *
 * `sources` is a pair of thunks rather than a loaded array (#243). The freshness probe needs
 * ONLY the header tier: `dataVersion` is a hash of BRIEF_SCHEMA_VERSION plus every agent's
 * region run_ids, all of which live in a run's summary. So on a cache hit, which is the common
 * case because the background sweep prewarms this report, the full tier is never loaded and
 * every agent's finding bodies are neither fetched nor Zod-validated. /reports used to pay that
 * on every render and throw the result away.
 *
 * The stored snapshot is stamped with the HEADER-tier dataVersion, which is also what
 * loadOverviewBrief probes with. Before this, /reports and the sweep stamped it from the full
 * tier while the Overview compared against the header tier, and the two could disagree
 * permanently for an account with one unparseable run body, hiding the Overview's brief prose
 * until that document aged out of the window (see loadOne in lib/agent-runs.ts). Anchoring every
 * writer and every reader at the same tier removes that disagreement by construction.
 */
export async function ensureReport(
  tenantId: string,
  ctx: AccountContext,
  sources: ViewSources,
  now: Date,
  deps: EnsureDeps = liveDeps(ctx),
  policy: EnsurePolicy = {},
): Promise<ReportModel> {
  return (await ensureReportWithOutcome(tenantId, ctx, sources, now, deps, policy)).model;
}

/**
 * ensureReport, plus what it did. For the regenerate handler (`lib/jobs/brief-regenerate.ts`),
 * whose completion marker must report the outcome decided HERE rather than infer it afterwards,
 * and for the prewarm, which backs off on `persisted: false` (lib/brief-save-backoff.ts, #657).
 * Same default parameter as ensureReport, so a caller passing `undefined` for deps still gets
 * narrativeDepsFor evaluated ahead of the cache-hit fast path (see lib/brief-narrative.ts).
 */
export async function ensureReportWithOutcome(
  tenantId: string,
  ctx: AccountContext,
  sources: ViewSources,
  now: Date,
  deps: EnsureDeps = liveDeps(ctx),
  policy: EnsurePolicy = {},
): Promise<EnsureResult> {
  const core = buildBriefCore(await sources.headers(), now);
  const account = { label: ctx.label, accountId: ctx.accountId };
  const fullInput = async (): Promise<BriefInput> => ({
    ...core,
    ...briefSections(await sources.full()),
  });

  // Ambient/empty contexts (no connected account) do not persist. Compose fresh.
  if (!ctx.accountId) {
    const input = await fullInput();
    const generated = await deps.generate(input).catch((e) => {
      console.error("[brief] narrative generation failed (ambient context)", e);
      return null;
    });
    const model = composeReport(input, generated?.narrative ?? null, account, generated?.modelId ?? null);
    return { model, outcome: generatedOutcome(model), persisted: true };
  }

  // De-dupe concurrent warms of the same (tenant, account, week) within one process. Since
  // /reports stopped generating (spec 2026-09-23) no current caller issues two at once: the
  // prewarm loops accounts sequentially and a Lambda environment runs one invocation at a time.
  // Kept because it costs nothing and a future caller could. The archive write is idempotent,
  // so this only ever avoided a double spend.
  const date = weekStartOf(now);
  const key = `${tenantId}:${ctx.accountId}:${date}`;
  const existing = inFlightWarms.get(key);
  if (existing) return existing;

  const pending = warmSnapshot(ctx, date, core, fullInput, account, deps, policy);
  inFlightWarms.set(key, pending);
  try {
    return await pending;
  } finally {
    inFlightWarms.delete(key);
  }
}

async function warmSnapshot(
  ctx: AccountContext,
  date: string,
  core: BriefCore,
  fullInput: () => Promise<BriefInput>,
  account: { label: string; accountId: string | null },
  deps: EnsureDeps,
  policy: EnsurePolicy,
): Promise<EnsureResult> {
  const cached = await deps.archive.getReport(date, ctx).catch((e) => {
    console.error(`[brief] archive read failed (account=${ctx.accountId})`, e);
    return null;
  });
  // Consecutive degraded generations at this dataVersion. Stays 0 unless the block below
  // finds a fresh-but-degraded snapshot, so a dataVersion change resets the budget.
  let priorAttempts = 0;
  if (cached && cached.dataVersion === core.dataVersion) {
    // Serve a fresh cache hit.
    //
    // Returning HERE, before fullInput(), is the whole point of #243: everything below this
    // block is what a cache hit gets to skip.
    if (!cached.degraded) return { model: cached, outcome: "cached", persisted: true };
    // A DEGRADED snapshot is still regenerated so a transient narrative failure self-heals
    // rather than sticking until the data changes, but on a BACKOFF rather than on every
    // sweep tick. Without one, an account whose narrative fails DETERMINISTICALLY (a contract
    // violation on its own data, say, which throws BriefProseRedactedError and is not retried)
    // paid a full-tier read of every finding body of every agent PLUS a Bedrock call every 10
    // minutes, indefinitely: ~144 of each per day, for one account, at full token price.
    //
    // The wait costs nothing a customer can see. deliverReports and deliverSlackReports both
    // skip `snap.degraded` outright, so a degraded report was never going to be sent; the only
    // thing the backoff delays is how soon a RECOVERY is noticed, and against a weekly
    // artifact the 30-minute floor is immaterial.
    if (!policy.ignoreDegradedBackoff && !degradedRetryDue(cached, core.generatedAt)) {
      return { model: cached, outcome: "cached", persisted: true };
    }
    priorAttempts = cached.degradedAttempts ?? 0;
  } else if (cached && cached.degraded === false && policy.refreshStale === false) {
    // A healthy snapshot for THIS week whose dataVersion has moved on, and a caller that does
    // not want to pay to chase it. Serve it rather than regenerating.
    //
    // Safe because the prose carries no facts that could go stale in a misleading way: the
    // system prompt forbids numbers, dollar figures, severity words and resource names in every
    // prose field, `enforceBriefContract` repairs violations, and every count rendered beside
    // the prose is computed in code from live data. Same-week narrative next to live numbers is
    // what the architecture already guarantees, not a compromise made here.
    //
    // Scoped to the same week by construction: `date` is weekStartOf(now), so a week rollover
    // reads a different key entirely and misses, which is what still gets each week its brief.
    return { model: cached, outcome: "cached", persisted: true }; // the refreshStale === false branch
  }

  const input = await fullInput();
  const generated = await deps.generate(input).catch((e) => {
    console.error(`[brief] narrative generation failed (account=${ctx.accountId})`, e);
    return null;
  });
  const composed = composeReport(
    input,
    generated?.narrative ?? null,
    account,
    generated?.modelId ?? null,
  );
  // Carry the counter forward only while still degraded; a recovered report drops the field,
  // which is what makes recovery reset the backoff.
  const attempts = priorAttempts + 1;
  const model = composed.degraded ? { ...composed, degradedAttempts: attempts } : composed;
  if (model.degraded && attempts >= DEGRADED_STUCK_ATTEMPTS) {
    // Past this many consecutive failures the report is not blipping, it is stuck, and the
    // customer's weekly brief is silently never delivered. Emitted here rather than on every
    // failure precisely because the backoff makes the retries sparse: without a marker, the
    // quieter loop would also be a quieter outage. The marker records the account, the attempt
    // count and the week, for an operator's metric filter or a search of the log.
    logOpsError(OPS_EVENTS.briefDegradedStuck, {
      accountId: ctx.accountId,
      attempts,
      weekStart: date,
    });
  }
  // A rejected write is reported, not thrown: the callers decide what it costs (the prewarm
  // backs off, Regenerate reports a failure), and none of them may throw.
  const writeErrorName = await deps.archive.putReport(date, model, ctx).then(
    () => undefined,
    (e: unknown) => {
      console.error("[brief] archive write failed", e);
      return e instanceof Error && e.name ? e.name : "unknown";
    },
  );
  if (writeErrorName !== undefined) {
    return { model, outcome: generatedOutcome(model), persisted: false, writeErrorName };
  }
  return { model, outcome: generatedOutcome(model), persisted: true };
}

export interface OverviewBrief {
  input: BriefCore;
  executive: ReportModel["executive"] | null;
  technical: ReportModel["technical"] | null;
  /**
   * The ranked actions for the Overview's brief card (spec 1.3).
   *
   * Typed as the NARROW RankedAction, not PriorityRow, and that is what keeps this function on
   * the header tier: a PriorityRow is built by resolving finding ids against `candidates`, which
   * only a full-tier read carries, and the card renders none of what that resolution buys. The
   * snapshot branch passes its PriorityRows straight through (they satisfy the narrow shape).
   *
   * Empty whenever the prose is null: ranked actions under the mechanical fallback paragraph
   * would be claiming a narrative this brief does not have.
   */
  priorities: RankedAction[];
}

/**
 * Cheap server-side read for the Overview: current stats always, composed prose only when fresh.
 * Never calls Bedrock (the sweep pre-warms).
 *
 * Header tier. The Overview shows counts, dollars, cached prose and the cached ranked actions,
 * none of which come from a finding body, so it takes AgentView and builds only the core packet.
 * The actions stay on this tier because the card renders only their title, rationale and finding
 * ids; resolving a PriorityRow's severity and agent would need `candidates`, and does not. The freshness check still
 * compares against the same dataVersion the sweep wrote: dataVersionOf reads regionRuns[].run_id,
 * which is identical at both tiers, so the cache keeps hitting.
 */
export async function loadOverviewBrief(
  tenantId: string,
  ctx: AccountContext,
  views: AgentView[],
  now: Date,
  deps: { archive: Pick<ReportArchive, "getReport"> } = { archive: liveReportArchive },
): Promise<OverviewBrief> {
  const input = buildBriefCore(views, now);
  if (!ctx.accountId) return { input, executive: null, technical: null, priorities: [] };
  const snap = await deps.archive.getReport(weekStartOf(now), ctx).catch(() => null);
  // Same WEEK is the freshness bar here, NOT an exact dataVersion match, and that relaxation is
  // what lets the prewarm stop chasing dataVersion (see EnsurePolicy). Requiring the exact match
  // meant this prose blanked out the moment any agent ran, so the only way to keep the Overview
  // populated was to regenerate the brief on every scan.
  //
  // The prose cannot go stale in a misleading way, by the same construction the stale branch of
  // warmSnapshot relies on: no numbers, dollar figures, severity words or resource names appear
  // in any prose field, and `input` beside it is rebuilt from the live header tier on every
  // render. What the reader sees is this week's narrative next to this moment's numbers.
  //
  // getReport is keyed by weekStartOf(now), so "same week" needs no comparison of its own: a
  // different week is a different object.
  if (snap && !snap.degraded) {
    // priorities is already on the object this branch fetched for the prose. No extra read, and
    // no extra tier: the card reads only title, rationale and findingIds off each row.
    return {
      input,
      executive: snap.executive,
      technical: snap.technical,
      priorities: snap.priorities,
    };
  }
  return { input, executive: null, technical: null, priorities: [] };
}
