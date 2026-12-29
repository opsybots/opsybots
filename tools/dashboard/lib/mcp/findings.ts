// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { createHash } from "node:crypto";
import { z } from "zod";
import { Severity as SeverityEnum, type AgentRun, type Severity } from "@/lib/schema/findings";
import type { Suppression } from "@/lib/schema/suppressions";
import { AGENT_PILLARS } from "@/lib/agents.generated";
import { isAwsRegion } from "@/lib/aws-region";
import { PRACTICES } from "@/lib/practices.generated";
import { agentDef } from "@/lib/pillars";
import { gatherSuppressions, loadLatestFindings } from "@/lib/findings-source";
import {
  aggregateFindings,
  applyFilters,
  compareFindings,
  isSuppressionNotice,
  type AggregatedFinding,
} from "@/lib/all-findings";
import { acceptedResources, overlaySuppressions } from "@/lib/suppression-overlay";
import { isActiveSuppression } from "@/lib/suppressions";
import {
  SEVERITY_ORDER,
  acceptedOf,
  affectedTotal,
  effectiveSeverityOf,
  isSuppressionPending,
} from "@/lib/findings";
import { checkNameOf, findingsForPractice, rollupPractices } from "@/lib/practices";
import { cursorOf, sliceAfter, type FindingCursor, type SlimFinding } from "@/lib/findings-slice";
import type { LoadedAgentFull } from "@/lib/agent-runs";
import type { OpenedAccount } from "./accounts";
import { findingLink } from "./links";
import {
  ACCOUNT_WIDE_AGENTS,
  scanReport,
  type ScanReport,
  type ScanRow,
  type ScannedAgent,
} from "./scan-report";
import { ToolError } from "./tool-error";
import { cmp, cut, joinNames, known, who, whoMid } from "./text";

export interface ListFindingsArgs {
  severity?: Severity;
  agent?: string;
  region?: string;
  practice?: string;
  include_accepted?: boolean;
  limit?: number; // 1 to 100, default 50
  cursor?: string;
}

export interface FindingRow {
  id: string;
  severity: Severity;
  title: string;
  agent: string;
  region: string;
  resource_type: string;
  resource_count: number;
  first_resources: string[];
  monthly_cost_usd: number | null;
  accepted: "no" | "partly" | "yes";
}

export interface FindingsPage {
  account: { id: string; label: string };
  totals: { matching: number; by_severity: Record<Severity, number>; accepted_hidden: number };
  findings: FindingRow[];
  next_cursor: string | null;
  scans: ScanRow[];
  warnings: string[];
}

export interface FindingDetail extends Omit<FindingRow, "first_resources" | "resource_count"> {
  description: string;
  recommendation: string;
  resources: { listed: string[]; total: number };
  /** The ones someone accepted, when that is only some of them. */
  accepted_resources: string[];
  best_practices: { id: string; label: string }[];
  scanned_at: string;
  dashboard_link: string;
  warnings: string[];
}

const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 100;
const FIRST_RESOURCES = 3;

const CursorSchema = z.object({
  severity: SeverityEnum,
  agentName: z.string(),
  title: z.string(),
  finding_id: z.string(),
  region: z.string(),
  /** Fingerprint of the runs the page before was read from. */
  scans: z.string(),
});

/** The first 16 hex digits of SHA-256 over the sorted run IDs of every agent's latest runs. */
function scansOf(agents: LoadedAgentFull[]): string {
  const ids = agents.flatMap((a) => a.region_runs.map((r) => r.run_id)).sort(cmp);
  return createHash("sha256").update(JSON.stringify(ids)).digest("hex").slice(0, 16);
}

function encodeCursor(c: FindingCursor, scans: string): string {
  return Buffer.from(JSON.stringify({ ...c, scans }), "utf8").toString("base64url");
}

function decodeCursor(raw: string): z.infer<typeof CursorSchema> {
  const bad = new ToolError("That cursor is not valid. Call list_findings again without one.");
  try {
    const parsed = CursorSchema.safeParse(JSON.parse(Buffer.from(raw, "base64url").toString("utf8")));
    if (!parsed.success) throw bad;
    return parsed.data;
  } catch {
    throw bad;
  }
}

function scannedAgents(agents: LoadedAgentFull[]): ScannedAgent[] {
  return agents.map((a) => ({
    agentId: a.agent_id,
    regionRuns: a.region_runs,
    readFailed: a.runs_read_failed,
    stateReadFailed: a.state_read_failed,
    schedules: a.schedules,
    lambda: a.lambda,
  }));
}

interface Loaded {
  findings: AggregatedFinding[];
  agents: LoadedAgentFull[];
  /** Each agent's acceptances that are in force today, or null when its file could not be read. */
  acceptances: Record<string, Suppression[] | null>;
  report: ScanReport;
}

/**
 * The severity before any acceptance. The scanner stores an accepted finding as info, so an agent
 * asked for critical findings would be told there are none.
 */
function withRealSeverity(f: AggregatedFinding): AggregatedFinding {
  const real = SeverityEnum.safeParse(effectiveSeverityOf(f));
  return real.success ? { ...f, severity: real.data } : f;
}

const dayOf = (now: Date): string => now.toISOString().slice(0, 10);

/**
 * The same read and overlay the Findings page uses, plus what the scans could not read. The page
 * shows the stored severity and this gives the real one, so the rows are sorted again: the cursor
 * relies on that order.
 */
async function load(account: OpenedAccount, now: Date): Promise<Loaded> {
  const { runs, agents } = await loadLatestFindings(account.ctx);
  const agentIds = [...new Set(runs.map((r) => r.agentId))];
  const sups = await gatherSuppressions(agentIds, account.ctx);
  const today = dayOf(now);
  const findings = overlaySuppressions(aggregateFindings(runs), (f) => sups[f.agentId] ?? null, today)
    .map(withRealSeverity)
    .sort(compareFindings);
  const acceptances = Object.fromEntries(
    Object.entries(sups).map(([id, s]) => [id, s?.filter((x) => isActiveSuppression(x, today)) ?? null]),
  );
  const unread = agentIds.filter((id) => sups[id] === null);
  const report = scanReport(scannedAgents(agents), account.enabledAgents, unread, now);
  return { findings, agents, acceptances, report };
}

const NoticeSchema = z.object({
  applied: z.array(z.object({ finding_id: z.string(), mode: z.string() })),
});

/** The IDs a run applied a "drop" to, from the notice it stores about its acceptances. */
function dropsIn(run: AgentRun): string[] {
  const raw = run.findings.find((f) => isSuppressionNotice(f, run.agent_id))?.evidence.raw;
  const notice = NoticeSchema.safeParse(raw);
  return notice.success ? notice.data.applied.filter((s) => s.mode === "drop").map((s) => s.finding_id) : [];
}

/**
 * How many findings a "drop" keeps out of the stored results, so that no list or count holds them.
 * `set` are the ones still set that way. `ended` are ones the last scan found and left out, whose
 * entry is now gone, changed or unreadable.
 *
 * Follows `apply` in the agents' suppressions.py: the first entry for the whole finding decides,
 * else the first for some of its resources, which drops the finding only when the scan found no
 * others, listed or not. A run's notice names that entry either way, so a finding the run kept is
 * told apart by being in the stored results.
 */
function leftOut(loaded: Loaded, agent?: string): { set: number; ended: number } {
  const out = { set: 0, ended: 0 };
  for (const a of loaded.agents) {
    if (agent !== undefined && a.agent_id !== agent) continue;
    const stored = new Set(loaded.findings.filter((f) => f.agentId === a.agent_id).map((f) => f.finding_id));
    const dropped = new Set(a.region_runs.flatMap(dropsIn));
    const entries = loaded.acceptances[a.agent_id] ?? [];
    for (const id of new Set([...entries.map((s) => s.finding_id), ...dropped])) {
      if (stored.has(id)) continue;
      const own = entries.filter((s) => s.finding_id === id);
      const whole = own.find((s) => !s.resource_ids?.length);
      if ((whole ?? own[0])?.mode === "drop" && (whole || dropped.has(id))) out.set += 1;
      else if (dropped.has(id)) out.ended += 1;
    }
  }
  return out;
}

const changedWarning = (n: number): string =>
  n === 1
    ? "What is accepted changed after the last scan for 1 finding. Its severity and cost here are current, but its resources are as of that scan."
    : `What is accepted changed after the last scan for ${n} findings. Their severity and cost here are current, but their resources are as of that scan.`;

const setOutWarning = (n: number): string =>
  n === 1
    ? "1 finding is set to be left out of the results entirely, so it is not listed or counted here, even with include_accepted. If that problem still exists, nothing here shows it."
    : `${n} findings are set to be left out of the results entirely, so they are not listed or counted here, even with include_accepted. If one of those problems still exists, nothing here shows it.`;

const endedOutWarning = (n: number): string =>
  n === 1
    ? "1 finding was found by the last scan but left out of its results, by a setting that has since changed or could not be read. It is not listed or counted here, even with include_accepted, until the next scan."
    : `${n} findings were found by the last scan but left out of its results, by a setting that has since changed or could not be read. They are not listed or counted here, even with include_accepted, until the next scan.`;

function severityCounts(rows: { severity: Severity }[]): Record<Severity, number> {
  const out = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0])) as Record<Severity, number>;
  for (const r of rows) out[r.severity] += 1;
  return out;
}

const costOf = (f: { recommendation: { estimated_impact_usd_monthly?: number | null } }): number | null =>
  f.recommendation.estimated_impact_usd_monthly ?? null;

function toRow(f: SlimFinding): FindingRow {
  return {
    id: f.finding_id,
    severity: f.severity,
    title: f.title,
    agent: f.agentId,
    region: f.region,
    resource_type: f.resource.type,
    resource_count: f.resource.total_count,
    first_resources: f.resource.ids.slice(0, FIRST_RESOURCES),
    monthly_cost_usd: costOf(f),
    accepted: acceptedOf(f),
  };
}

/** Whether this practice's checks all ran and finished, over the runs the question covers. */
function practiceUnfinished(agents: LoadedAgentFull[], practice: string, region?: string): boolean {
  const rows = rollupPractices(
    agents.map((a) => ({
      agentId: a.agent_id,
      displayName: agentDef(a.agent_id).displayName,
      regionRuns: region ? a.region_runs.filter((r) => r.scope.aws_region === region) : a.region_runs,
    })),
  );
  const row = rows.find((r) => r.id === practice);
  return (
    row !== undefined &&
    (row.agentsWithoutData.length > 0 ||
      row.checksNotRun.length > 0 ||
      row.states.some((st) => st.status === "error"))
  );
}

const PRACTICE_WARNING =
  "The checks behind this best practice did not all run and finish for what was asked, so an empty list does not mean it has no gaps. Call check_best_practices for its status.";

export async function listFindings(
  account: OpenedAccount,
  args: ListFindingsArgs,
  now: Date,
): Promise<FindingsPage> {
  const loaded = await load(account, now);
  const { findings, agents, report } = loaded;

  if (
    args.agent !== undefined &&
    !known(args.agent) &&
    !agents.some((a) => a.agent_id === args.agent) &&
    !findings.some((f) => f.agentId === args.agent)
  ) {
    throw new ToolError(
      `No agent is called ${cut(args.agent)}. The agents are: ${Object.keys(AGENT_PILLARS).join(", ")}.`,
    );
  }
  if (args.region !== undefined) {
    // A region has results when some agent's latest run there did not fail, or a finding names it.
    const regions = new Set([
      ...agents.flatMap((a) =>
        a.region_runs.filter((r) => r.run_status !== "failure").map((r) => r.scope.aws_region),
      ),
      ...findings.map((f) => f.region),
    ]);
    if (!regions.has(args.region)) {
      const shown = [...regions].filter(isAwsRegion).sort(cmp);
      throw new ToolError(
        `No readable results for ${cut(args.region)} in this account. Regions with results: ${shown.length > 0 ? shown.join(", ") : "none"}. Call list_findings without a region to see which scans failed or could not be read.`,
      );
    }
  }
  if (args.practice !== undefined && !PRACTICES.some((p) => p.id === args.practice)) {
    throw new ToolError(
      `No best practice has the ID ${cut(args.practice)}. Call check_best_practices to see them.`,
    );
  }
  const cursor = args.cursor === undefined ? null : decodeCursor(args.cursor);

  const limit = Math.min(MAX_LIMIT, Math.max(1, Math.floor(args.limit ?? DEFAULT_LIMIT)));
  const scoped = args.practice ? findingsForPractice(findings, args.practice) : findings;
  const base = { agent: args.agent, region: args.region, severity: args.severity };
  const all = applyFilters(scoped, { ...base, showSuppressed: true });
  const shown = args.include_accepted ? all : applyFilters(scoped, { ...base, showSuppressed: false });

  const scans = scansOf(agents);
  const page = sliceAfter(shown, cursor, limit + 1);
  const hasMore = page.length > limit;
  const rows = page.slice(0, limit);

  // An empty list is only an answer when the scans behind it ran, so say when they did not.
  const own: string[] = [];
  if (cursor !== null && cursor.scans !== scans) {
    own.push(
      "The scans behind this list changed since the last page, so rows may have moved or be missing. Start again without a cursor.",
    );
  }
  if (args.region !== undefined && args.agent === undefined && !report.regions.includes(args.region)) {
    own.push(
      "No agent that scans region by region has a readable scan of the region asked for, so an empty list does not mean that region is clean.",
    );
  }
  if (args.practice !== undefined && practiceUnfinished(agents, args.practice, args.region)) {
    own.push(PRACTICE_WARNING);
  }
  if (args.agent !== undefined && args.region !== undefined) {
    const there = agents
      .filter((a) => a.agent_id === args.agent)
      .some((a) => a.region_runs.some((r) => r.scope.aws_region === args.region && r.run_status !== "failure"));
    if (!there) {
      own.push(
        ACCOUNT_WIDE_AGENTS.has(args.agent) && args.region !== "us-east-1"
          ? `${who(args.agent)} scans the whole account and lists its findings under us-east-1, so call again with that region or none.`
          : `There are no readable results from ${whoMid(args.agent)} for the region asked for, so an empty list does not mean that region is clean.`,
      );
    }
  }

  const changed = shown.filter(isSuppressionPending).length;
  if (changed > 0) own.push(changedWarning(changed));
  const out = leftOut(loaded, args.agent);
  if (out.set > 0) own.push(setOutWarning(out.set));
  if (out.ended > 0) own.push(endedOutWarning(out.ended));

  return {
    account: { id: account.id, label: account.label },
    totals: {
      matching: shown.length,
      by_severity: severityCounts(shown),
      accepted_hidden: all.length - shown.length,
    },
    findings: rows.map(toRow),
    next_cursor: hasMore ? encodeCursor(cursorOf(rows[rows.length - 1]!), scans) : null,
    scans: report.scans,
    warnings: [...own, ...report.warnings],
  };
}

export async function getFinding(
  account: OpenedAccount,
  args: { finding_id: string; region?: string },
  now: Date,
): Promise<FindingDetail> {
  const { findings, agents, acceptances, report } = await load(account, now);
  const id = args.finding_id;
  const withId = findings.filter((f) => f.finding_id === id);
  let matches = withId;
  if (args.region !== undefined) matches = matches.filter((f) => f.region === args.region);

  if (matches.length === 0) {
    if (args.region !== undefined && withId.length > 0) {
      const where = [...new Set(withId.map((f) => f.region))].filter(isAwsRegion).sort(cmp);
      const asked = cut(args.region);
      const lead = `The latest scans show finding ${cut(id)}`;
      if (where.length === 0) {
        throw new ToolError(`${lead}, but not in ${asked}. Call again without a region.`);
      }
      throw new ToolError(
        where.length === 1
          ? `${lead} in ${where[0]}, not in ${asked}. Call again with that region.`
          : `${lead} in ${joinNames(where)}, not in ${asked}. Call again with one of them as region.`,
      );
    }
    // Whatever the reason, a missing ID alone never says the finding was fixed.
    throw new ToolError(
      `No finding ${cut(id)} in the latest scans that could be read. That alone does not mean it was fixed: it may have been accepted, or the scan that would show it may not have run. Call list_findings to see when each agent last ran and what it could not check.`,
    );
  }

  const regions = [...new Set(matches.map((f) => f.region))].sort(cmp);
  if (regions.length > 1) {
    const shown = regions.filter(isAwsRegion);
    throw new ToolError(
      shown.length < 2
        ? `Finding ${cut(id)} is in more than one region. Call again with a region from list_findings.`
        : `Finding ${cut(id)} is in ${joinNames(shown)}. Call again with one of them as region.`,
    );
  }

  // A guard, should two rows ever share the ID and the region: the newest run's is the current one.
  const startedAt = new Map<string, number>();
  for (const a of agents) for (const r of a.region_runs) startedAt.set(r.run_id, Date.parse(r.run_started_at));
  const at = (f: AggregatedFinding): number => startedAt.get(f.runId) ?? Number.NEGATIVE_INFINITY;
  const f = matches.reduce((best, x) => (at(x) > at(best) ? x : best));
  const run = agents.flatMap((a) => a.region_runs).find((r) => r.run_id === f.runId);

  const check = checkNameOf(f);
  return {
    id: f.finding_id,
    severity: f.severity,
    title: f.title,
    agent: f.agentId,
    region: f.region,
    resource_type: f.resource.type,
    monthly_cost_usd: costOf(f),
    accepted: acceptedOf(f),
    description: f.description,
    recommendation: f.recommendation.summary,
    resources: { listed: f.resource.ids, total: affectedTotal(f.resource) },
    accepted_resources: acceptedResources(f, acceptances[f.agentId] ?? null, dayOf(now)),
    best_practices:
      check === null
        ? []
        : PRACTICES.filter((p) => p.checks.some((c) => c.agent === f.agentId && c.check === check)).map(
            (p) => ({ id: p.id, label: p.label }),
          ),
    scanned_at: run?.run_started_at ?? "",
    dashboard_link: findingLink(account.id, f.finding_id),
    warnings: [...(isSuppressionPending(f) ? [changedWarning(1)] : []), ...report.warnings],
  };
}
