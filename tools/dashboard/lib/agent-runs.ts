// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { listRunKeys, fetchRuns, fetchRun } from "@/lib/aws/s3";
import {
  cachedListAgentIds,
  cachedListRunKeys,
  cachedFetchRunHeaders,
} from "@/lib/aws/s3-cache";
import { describeAgentLambda, type LambdaState } from "@/lib/aws/lambda";
import { listAgentSchedules, type ScheduleRule } from "@/lib/aws/eventbridge";
import type { AgentRun, RunHeader } from "@/lib/schema/findings";
import { ambientContext, type AccountContext } from "@/lib/aws/client";
import { latestRunPerRegion } from "@/lib/pillars";

/**
 * Upper bound on run bodies read per agent. Region is NOT in the S3 key partition
 * (agent_id/account_id/year/month/day/run_id), it lives in the run JSON (scope.aws_region),
 * so "latest run per region" cannot be derived from listing keys alone. This cap is the
 * fallback window for when the deployed region set is unknown.
 */
export const RUN_WINDOW_CAP = 15;

/** Parse the agent Lambda's REGIONS env ("us-east-1,us-west-2") into a list. */
export function deployedRegions(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * Targeted batches to attempt before giving up on early stopping and reading the rest of the
 * window in one go. Keeps the common case (coverage reached in the first batch or two) at its
 * minimum read count while bounding the round trips when a wanted region simply is not there.
 */
export const MAX_TARGETED_BATCHES = 3;

/**
 * Read newest-first until every wanted region has at least one document, or the cap is hit.
 *
 * latestRunPerRegion keeps exactly one run per region and discards the rest, so once every
 * deployed region is covered, further reads are provably wasted. A one-region account reads
 * one body instead of fifteen.
 *
 * `want` empty means the deployed set is unknown (the function has no REGIONS variable), so this falls
 * back to reading the full capped window, which is the pre-existing behavior exactly.
 *
 * Known limitation, deliberate: the never-covered path (every batch comes back short of
 * covering `want`) is reachable, and one account-global agent takes it every time.
 * commitment-scanner defines no REGIONS env var (its Environment.Variables block in
 * cloudformation/opsybots-onboarding.yaml has no REGIONS key), so deployedRegions returns []
 * for it and it takes the `want.length === 0` branch above: one batch, the full window.
 * iam-auditor DOES set `REGIONS: !Ref Regions`, because its Access Analyzer check reads every
 * region, but every one of its runs carries aws_region us-east-1, so on an account scanning
 * more than one region its wanted set is never covered. The other route in is a multi-region
 * agent where a deployed region has no run among the newest keys yet, for example just after a
 * customer adds a scan region and before that region's first scheduled run completes. Either
 * way, after MAX_TARGETED_BATCHES unproductive batches the rest of the window is read in one go
 * rather than continuing one targeted batch at a time (see below).
 *
 * Ordering assumption: this treats key order (S3 LastModified descending, from listRunKeys)
 * as a proxy for run_started_at descending, which is what latestRunPerRegion actually compares.
 * The two usually agree but can diverge, for example a "Run now" invoke that starts after a
 * scheduled run in the same region but finishes (and so is written) before it. If that happens,
 * an already-covered region can stop the read before its later-started run is seen. The
 * consequence is cosmetic: that region shows a slightly older run until the next cycle, never
 * a wrong region or a crash, so this is left as a known limitation rather than fixed here.
 */
export async function fetchCovering<T extends { scope: { aws_region: string } }>(
  keys: string[],
  want: string[],
  fetchBatch: (batch: string[]) => Promise<T[]>,
  cap: number = RUN_WINDOW_CAP,
): Promise<T[]> {
  const limit = Math.min(keys.length, cap);
  if (limit === 0) return [];
  // With no target set there is nothing to stop early ON, so read the window in one batch.
  const batchSize = want.length > 0 ? want.length : limit;
  const out: T[] = [];
  const seen = new Set<string>();
  let batchesRead = 0;
  for (let i = 0; i < limit; ) {
    // After MAX_TARGETED_BATCHES unproductive targeted batches, stop taking small bites and
    // read everything left in this agent's window in one batch. Bounds round trips when a
    // wanted region simply never shows up, at the cost of the read-count saving early
    // stopping was designed to provide in that case only.
    const end =
      want.length > 0 && batchesRead >= MAX_TARGETED_BATCHES
        ? limit
        : Math.min(i + batchSize, limit);
    const docs = await fetchBatch(keys.slice(i, end));
    out.push(...docs);
    batchesRead++;
    for (const d of docs) seen.add(d.scope.aws_region);
    if (want.length > 0 && want.every((r) => seen.has(r))) break;
    i = end;
  }
  return out;
}

export interface LoadedAgent {
  agent_id: string;
  region_runs: RunHeader[];
  /** True when loadOne's swallow emptied region_runs because this agent's run listing or run
   *  documents could not be read. Without it that empty list reads exactly like an agent that has
   *  not run yet (#535). Always false on loadAgentFull, which throws instead of swallowing. */
  runs_read_failed: boolean;
  /** True when describing the agent's function or listing its schedules threw. Those two reads
   *  fall back to "not deployed" and "no schedules", which read as facts about the account, so
   *  this keeps "could not look" apart from "is gone". */
  state_read_failed: boolean;
  lambda: LambdaState;
  schedules: ScheduleRule[];
}

export interface LoadedAgentFull extends Omit<LoadedAgent, "region_runs"> {
  region_runs: AgentRun[];
}

async function loadOne<T extends RunHeader>(
  agent_id: string,
  ctx: AccountContext,
  fetchBatch: (batch: string[], ctx: AccountContext) => Promise<T[]>,
  opts: { swallow?: boolean } = {},
): Promise<Omit<LoadedAgent, "region_runs"> & { region_runs: T[] }> {
  // swallow=true (the default, used by loadAgents/loadAgentsFull) gives every agent in a
  // multi-agent roll-up per-agent failure isolation: one agent's read error becomes an empty
  // region_runs for that agent rather than rejecting the whole Promise.all. loadAgentFull below
  // passes swallow=false, since a single-agent page has nothing else to isolate the failure
  // from and needs the real error (e.g. AwsAccessError) to surface instead of a silent "no runs".
  const swallow = opts.swallow ?? true;
  // Both swallowed reads record that they failed, so the empty list they leave behind stays
  // distinguishable from an agent with no runs.
  let runsReadFailed = false;
  const swallowed = (): [] => {
    runsReadFailed = true;
    return [];
  };
  // window: this asks for the newest RUN_WINDOW_CAP keys and nothing else, which is exactly the
  // shape listRunKeys can bound instead of paging through every run the account ever wrote.
  let stateReadFailed = false;
  const keysPromise = cachedListRunKeys(agent_id, RUN_WINDOW_CAP, ctx, { window: true });
  const [keys, lambda, schedules] = await Promise.all([
    swallow ? keysPromise.catch(swallowed) : keysPromise,
    describeAgentLambda(agent_id, ctx).catch((): LambdaState => {
      stateReadFailed = true;
      return { exists: false, function_name: `${ctx.resourcePrefix}-${agent_id}` };
    }),
    listAgentSchedules(agent_id, ctx).catch((): ScheduleRule[] => {
      stateReadFailed = true;
      return [];
    }),
  ]);
  // Known limitation: the two tiers can disagree for one agent. fetchRuns validates every run
  // body's findings[] against AgentRun, and fetchEach has no per-key isolation, so a single run
  // whose findings[] fails that validation rejects this whole batch and the .catch below empties
  // this agent's runs entirely at the full tier (loadAgentsFull). fetchRunHeaders never touches
  // findings[], so the header tier (loadAgents) keeps all of that agent's runs unaffected. The
  // realistic trigger is drift between the hand-written Zod mirror in lib/schema/findings.ts and
  // the pydantic schema it mirrors.
  //
  // This used to also break the weekly brief's cache: dataVersionOf is built from
  // regionRuns[].run_id, the sweep stamped its snapshot from the full tier, and the Overview
  // probed from the header tier, so the two disagreed permanently for such an account and the
  // Overview's prose stayed hidden until the offending document aged out of this window. #243
  // anchored every writer and every reader at the header tier, so that half is gone. What
  // remains is narrower: such an agent contributes no CANDIDATES to the generated report.
  const coveringPromise = fetchCovering(
    keys.map((k) => k.key),
    deployedRegions(lambda.regions),
    (batch) => fetchBatch(batch, ctx),
  );
  const runs: T[] = swallow ? await coveringPromise.catch(swallowed) : await coveringPromise;
  return {
    agent_id,
    region_runs: latestRunPerRegion(runs),
    runs_read_failed: runsReadFailed,
    state_read_failed: stateReadFailed,
    lambda,
    schedules,
  };
}

/**
 * Header tier: every roll-up surface. Cannot see findings, by type.
 *
 * Reads through lib/aws/s3-cache.ts. Header documents are the safe thing to cache (a run key is
 * written once and never rewritten) and the valuable thing (a GET plus a whole-body parse for a
 * result the tier then keeps only the summary of).
 */
export async function loadAgents(ctx: AccountContext = ambientContext()): Promise<LoadedAgent[]> {
  const ids = await cachedListAgentIds(ctx);
  return Promise.all(ids.map((id) => loadOne(id, ctx, cachedFetchRunHeaders)));
}

/** Full tier: report generation (the Reports pages via loadTenantViewsFull, and the sweep's
 *  prewarm) and /findings (via gatherLatestFindings in findings-source.ts), the consumers that
 *  read findings[]. */
export async function loadAgentsFull(
  ctx: AccountContext = ambientContext(),
): Promise<LoadedAgentFull[]> {
  const ids = await cachedListAgentIds(ctx);
  // fetchRuns stays uncached on purpose: a full body carries every finding, so caching these
  // would trade a bounded S3 cost for an unbounded heap one. See lib/aws/s3-cache.ts.
  return Promise.all(ids.map((id) => loadOne(id, ctx, fetchRuns)));
}

/**
 * Full tier, single agent: the agent detail page (`/agents/[agent_id]`), which needs
 * region_runs with findings[] intact for its findings explorer. Unlike loadAgentsFull, a fetch
 * failure here is NOT swallowed (see loadOne's swallow option): this page renders exactly one
 * agent, so an AwsAccessError is itself the thing the page needs to show, not a reason to
 * quietly render "no runs yet" as if the agent were simply idle.
 */
export async function loadAgentFull(
  agent_id: string,
  ctx: AccountContext = ambientContext(),
): Promise<LoadedAgentFull> {
  return loadOne(agent_id, ctx, fetchRuns, { swallow: false });
}

/**
 * One run document by id. Returns null when the id is not in this agent's prefix, so callers
 * decide between notFound() (the run page) and a soft "unavailable" (the detail action, where
 * the run may simply have aged out between render and expand).
 *
 * Both calls delegate to ctx.source, so this works unchanged for the empty source.
 */
export async function fetchRunById(
  agent_id: string,
  run_id: string,
  ctx: AccountContext = ambientContext(),
): Promise<AgentRun | null> {
  const keys = await listRunKeys(agent_id, 10000, ctx);
  const key = keys.find((k) => k.run_id === run_id)?.key;
  if (!key) return null;
  return fetchRun(key, ctx);
}
