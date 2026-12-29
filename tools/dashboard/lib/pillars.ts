// SPDX-License-Identifier: Apache-2.0
// Pure pillar/status logic for the dashboard: the Overview, /agents, Current Stance, and the
// weekly/Slack briefs.
// No I/O. Reads only pre-computed run summaries (never iterates findings[]).

import { hasUnverifiedCheck } from "@/lib/check-coverage";
import type { AgentRun, RunHeader, SeverityCounts } from "@/lib/schema/findings";
import type { LambdaState } from "@/lib/aws/lambda";
import type { ScheduleRule } from "@/lib/aws/eventbridge";
import { formatUsdMonthly } from "@/lib/format";
import { AGENT_PILLARS } from "./agents.generated";

/**
 * Pull the "$N,NNN/mo identified ..." figure out of a run headline. Null when absent.
 *
 * Anchored to the word "identified", never to position. commitment-scanner's headline is
 * assembled from three conditional segments, so a positional match books underutilized or
 * expiring commitment spend as realizable savings when there are no coverage opportunities.
 */
export function parseIdentifiedUsd(headline: string): number | null {
  const m = headline.match(/\$([\d,]+)\/mo identified/);
  if (!m || m[1] === undefined) return null;
  const n = Number(m[1].replace(/,/g, ""));
  return Number.isFinite(n) ? n : null;
}

/** Pull an "N actionable" count out of a run headline. Null when absent. */
export function parseActionable(headline: string): number | null {
  const m = headline.match(/(\d+)\s+actionable/);
  if (!m || m[1] === undefined) return null;
  const n = Number(m[1]);
  return Number.isFinite(n) ? n : null;
}

export type AgentStatus = "risk" | "attention" | "healthy" | "failed" | "none";

/**
 * The one human wording for each status.
 *
 * It lived in components/status-indicator.tsx, unexported, and lib/pillar-cards.ts mirrored three
 * of its strings with nothing tying the two together, because a lib module must not import a
 * component. It sits here instead, beside the type it is keyed by, so the component and the card
 * view model both read the same source and the dependency runs downward.
 */
export const STATUS_LABEL: Record<AgentStatus, string> = {
  risk: "At risk",
  failed: "Scan failed",
  attention: "Attention",
  healthy: "Healthy",
  none: "No runs",
};

const STATUS_RANK: Record<AgentStatus, number> = {
  risk: 4,
  failed: 3,
  attention: 2,
  healthy: 1,
  none: 0,
};

/** Derive a single agent's status from its latest run. */
export function deriveAgentStatus(run: RunHeader | null): AgentStatus {
  if (!run) return "none";
  if (run.run_status === "failure") return "failed";
  const s = run.summary.severity_counts;
  if (s.critical > 0) return "risk";
  if (s.high > 0) return "attention";
  return "healthy";
}

/** Worst (highest-rank) status across a set. Empty -> "none". */
export function worstStatus(statuses: AgentStatus[]): AgentStatus {
  return statuses.reduce<AgentStatus>(
    (worst, s) => (STATUS_RANK[s] > STATUS_RANK[worst] ? s : worst),
    "none",
  );
}

export interface AgentAggregate {
  regions: string[];
  severityCounts: SeverityCounts;
  /** openCount: what every "N findings" on a roll-up says. */
  findingsCount: number;
  identifiedUsd: number | null;
  actionableCount: number | null;
  lastRunAt: string | null;
  status: AgentStatus;
}

/**
 * The minimum a run must carry to be grouped by region and ordered by recency. Constraining
 * to this rather than to RunHeader states what these two functions actually read, and lets a
 * test pass a small fixture without casting.
 */
export type RunRef = { scope: { aws_region: string }; run_started_at: string };

/** Latest run per scope.aws_region (max run_started_at wins). Order is region-insertion order. */
export function latestRunPerRegion<T extends RunRef>(runs: T[]): T[] {
  const byRegion = new Map<string, T>();
  for (const run of runs) {
    const region = run.scope.aws_region;
    const cur = byRegion.get(region);
    if (!cur || new Date(run.run_started_at) > new Date(cur.run_started_at)) {
      byRegion.set(region, run);
    }
  }
  return Array.from(byRegion.values());
}

/** The single most-recent run across regions, for single-value metadata. Null when empty. */
export function representativeRun<T extends RunRef>(runs: T[]): T | null {
  let best: T | null = null;
  for (const r of runs) {
    if (!best || new Date(r.run_started_at) > new Date(best.run_started_at)) best = r;
  }
  return best;
}

/** Region-complete rollup of an agent's per-region runs. Numbers only; prose stays per-run.
 *  Callers must pass one run per region (already grouped via latestRunPerRegion); this sums
 *  unconditionally and would double-count raw multi-run history for the same region. */
export function aggregateAgentRuns(runs: RunHeader[]): AgentAggregate {
  const severityCounts: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const regions = new Set<string>();
  let identifiedUsd: number | null = null;
  let actionableCount: number | null = null;
  let lastRunAt: string | null = null;
  for (const run of runs) {
    regions.add(run.scope.aws_region);
    const sc = run.summary.severity_counts;
    severityCounts.critical += sc.critical;
    severityCounts.high += sc.high;
    severityCounts.medium += sc.medium;
    severityCounts.low += sc.low;
    severityCounts.info += sc.info;
    const usd = parseIdentifiedUsd(run.summary.headline);
    if (usd !== null) identifiedUsd = (identifiedUsd ?? 0) + usd;
    const act = parseActionable(run.summary.headline);
    if (act !== null) actionableCount = (actionableCount ?? 0) + act;
    if (lastRunAt === null || new Date(run.run_started_at) > new Date(lastRunAt)) {
      lastRunAt = run.run_started_at;
    }
  }
  return {
    regions: Array.from(regions).sort(),
    severityCounts,
    findingsCount: openCount(severityCounts),
    identifiedUsd,
    actionableCount,
    lastRunAt,
    status: worstStatus(runs.map(deriveAgentStatus)),
  };
}

/** Total Bedrock inference cost of the current scan cycle: model_cost_usd summed across
 *  every agent's latest run per region. No-LLM agents (e.g. drift-watcher) contribute 0. */
export function fleetRunCostUsd(views: AgentView[]): number {
  let sum = 0;
  for (const v of views) for (const run of v.regionRuns) sum += run.metrics.model_cost_usd;
  return sum;
}

export type PillarId =
  | "security" | "cost" | "availability" | "operations" | "performance";

export interface PillarDef {
  id: PillarId;
  label: string;
  kind: "issues" | "cost";
}

/** Open findings below high. STATUS_LABEL.healthy means nothing critical or high, so a card may only
 *  look clean when this is zero too. An informational finding is not counted: it is not a gap. */
export function lesserCount(counts: SeverityCounts): number {
  return counts.medium + counts.low;
}

/**
 * How many findings there are to act on. An informational one is left out: it records what is there
 * (an inventory, a setting OpsyBots chose for its own resources) or a finding someone accepted, which
 * the agents store as info. Not the run's own `findings_count`, which includes them.
 */
export function openCount(counts: SeverityCounts): number {
  return counts.critical + counts.high + lesserCount(counts);
}

/** Under STATUS_LABEL.none, for a pillar with no agent runs. Not "planned": every pillar has a
 *  shipped agent. And not "not deployed": the agent list comes from the findings bucket, which
 *  shows that none has run, not why. The agents may be off, or turned on a minute ago. */
export const NO_RUNS_DETAIL =
  "No agent for this pillar has run in this account. An admin can turn one on.";

export const PILLARS: PillarDef[] = [
  { id: "security", label: "Security", kind: "issues" },
  { id: "cost", label: "Cost", kind: "cost" },
  { id: "availability", label: "Availability", kind: "issues" },
  { id: "operations", label: "Operations", kind: "issues" },
  { id: "performance", label: "Performance", kind: "issues" },
];

export interface AgentDef {
  displayName: string;
  pillarId: PillarId | null;
}

const AGENTS: Record<string, AgentDef> = Object.fromEntries(
  Object.entries(AGENT_PILLARS).map(([id, def]) => [
    id,
    { displayName: def.displayName, pillarId: def.pillarId as PillarId },
  ]),
);

function titleCase(id: string): string {
  return id
    .split(/[-_]/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");
}

/** Friendly name + primary pillar for an agent id. Unknown ids get a null pillar + a warning. */
export function agentDef(agentId: string): AgentDef {
  if (Object.hasOwn(AGENTS, agentId)) return AGENTS[agentId]!;
  console.warn(`[pillars] unmapped agent "${agentId}" — add it to AGENTS in lib/pillars.ts`);
  return { displayName: titleCase(agentId), pillarId: null };
}

export interface LeadStat {
  value: string;
  label: string;
}

/**
 * A view model over runs at either parse tier. AgentRun is assignable to RunHeader and TS
 * arrays are covariant, so AgentViewFull is assignable to AgentView: every existing consumer
 * takes a full view unchanged, and the compiler refuses the reverse. That is what stops a
 * roll-up page from reaching findings by accident.
 */
export interface AgentViewOf<T extends RunHeader> {
  agentId: string;
  displayName: string;
  pillarId: PillarId | null;
  status: AgentStatus;
  leadStat: LeadStat;
  lastRun: T | null;
  regionRuns: T[];
  aggregate: AgentAggregate;
  lambda: LambdaState;
  schedules: ScheduleRule[];
  /** True when this agent's runs could not be read. Absent when the source did not say. */
  runsReadFailed?: boolean;
  /** True when the agent's function or schedules could not be read. Absent when the source did not say. */
  stateReadFailed?: boolean;
}

/** Header tier: every roll-up surface, including the Overview (via loadTenantViews). */
export type AgentView = AgentViewOf<RunHeader>;
/** Full tier: report generation (the Reports pages and the sweep's prewarm, both via the lazy
 *  `full` thunk in lib/view-sources.ts) and /findings, the consumers that read findings[]. */
export type AgentViewFull = AgentViewOf<AgentRun>;

export const findingsWord = (n: number) => (n === 1 ? "finding" : "findings");

function buildLeadStat(agg: AgentAggregate, pillarId: PillarId | null): LeadStat {
  if (agg.regions.length === 0) return { value: "—", label: "no runs yet" };
  const word = findingsWord(agg.findingsCount);
  if (pillarId === "cost" && agg.identifiedUsd !== null) {
    return { value: formatUsdMonthly(agg.identifiedUsd), label: `${agg.findingsCount} ${word}` };
  }
  return { value: `${agg.findingsCount}`, label: word };
}

/** Map an agent summary (from discoverAgents) into a view model shared across the dashboard's
 *  roll-up surfaces (Overview, /agents, Current Stance, the briefs). */
export function buildAgentView<T extends RunHeader>(s: {
  agent_id: string;
  region_runs: T[];
  lambda: LambdaState;
  schedules: ScheduleRule[];
  runs_read_failed?: boolean;
  state_read_failed?: boolean;
}): AgentViewOf<T> {
  const def = agentDef(s.agent_id);
  const regionRuns = s.region_runs;
  const rep = representativeRun(regionRuns);
  const aggregate = aggregateAgentRuns(regionRuns);
  return {
    agentId: s.agent_id,
    displayName: def.displayName,
    pillarId: def.pillarId,
    status: aggregate.status,
    leadStat: buildLeadStat(aggregate, def.pillarId),
    lastRun: rep,
    regionRuns,
    aggregate,
    lambda: s.lambda,
    schedules: s.schedules,
    runsReadFailed: s.runs_read_failed,
    stateReadFailed: s.state_read_failed,
  };
}

export interface PillarRollup {
  id: PillarId;
  label: string;
  kind: "issues" | "cost";
  comingSoon: boolean;
  status: AgentStatus;
  metric: string;
  agents: AgentView[];
}

export interface Posture {
  status: AgentStatus;
  totalCritical: number;
  headline: string;
  /**
   * True only when every agent in every active pillar has at least one run to report.
   *
   * Same shape, and the same reason, as PillarCardView.allAgentsRan one level up: `worstStatus`
   * ranks "healthy" above "none", so a fleet holding one clean agent and one that has never run
   * rolls up to "healthy". `status` is deliberately left on that ranking (StatusDot and
   * pillarChips share it); this flag is what stops the HEADLINE claiming a clearance nothing
   * verified.
   *
   * Vacuously true for a fleet with no active pillars, which cannot mislead: that fleet's status
   * is "none" and its headline is "No scan data yet".
   */
  allAgentsRan: boolean;
}

function critOf(v: AgentView): number {
  return v.aggregate.severityCounts.critical;
}
function highOf(v: AgentView): number {
  return v.aggregate.severityCounts.high;
}

function pillarMetric(def: PillarDef, agents: AgentView[]): string {
  const names = agents.map((a) => a.displayName).join(", ");
  const count = `${agents.length} agent${agents.length === 1 ? "" : "s"}`;
  if (def.kind === "cost") {
    const total = agents.reduce((sum, a) => sum + (a.aggregate.identifiedUsd ?? 0), 0);
    return `~${formatUsdMonthly(total)} identified · ${count} · ${names}`;
  }
  const crit = agents.reduce((s, a) => s + critOf(a), 0);
  const high = agents.reduce((s, a) => s + highOf(a), 0);
  if (crit > 0) return `${crit} critical · ${count} · ${names}`;
  if (high > 0) return `${high} high · ${count} · ${names}`;
  return `Healthy · ${count} · ${names}`;
}

/** Group agent views into the five pillars (registry order). Empty pillars are not deployed. */
export function rollupPillars(views: AgentView[]): PillarRollup[] {
  return PILLARS.map((def) => {
    const agents = views.filter((v) => v.pillarId === def.id);
    const comingSoon = agents.length === 0;
    return {
      id: def.id,
      label: def.label,
      kind: def.kind,
      comingSoon,
      status: comingSoon ? "none" : worstStatus(agents.map((a) => a.status)),
      metric: comingSoon ? STATUS_LABEL.none : pillarMetric(def, agents),
      agents,
    };
  });
}

export interface PillarChip {
  id: PillarId;
  label: string;
  status: AgentStatus;
}

/** Chip view models for the pillar band on /agents (dot + label only). */
export function pillarChips(pillars: PillarRollup[]): PillarChip[] {
  return pillars
    .filter((p) => !p.comingSoon)
    .map(({ id, label, status }) => ({ id, label, status }));
}

/** Filter agent views to one pillar. Null or unknown ids return all views. */
export function filterByPillar(views: AgentView[], pillar: string | null): AgentView[] {
  if (!pillar || !PILLARS.some((p) => p.id === pillar)) return views;
  return views.filter((v) => v.pillarId === pillar);
}

/** Split a run headline on its first em dash into the mechanical lead and the narrative detail. */
export function splitHeadline(headline: string): { lead: string; detail: string } {
  const i = headline.indexOf("—");
  if (i < 0) return { lead: headline.trim(), detail: "" };
  return { lead: headline.slice(0, i).trim(), detail: headline.slice(i + 1).trim() };
}

/**
 * What a headline's lead says beyond how many findings there are, or "" when that is all it says.
 *
 * Most agents open with the count and its severities ("20 IAM findings (4 high, 5 medium)"), which
 * a card already shows. Some then add something it does not ("...; 2 forced within 90 days"), and a
 * clean or incomplete run has no count to drop, so its lead comes back whole.
 */
export function leadBeyondCount(lead: string): string {
  return lead.replace(
    /^(?:[A-Z][\w ]*: )?\d+ (?:[\w-]+ ){0,2}findings\b(?: in [\w-]+)?(?: \([^)]*\))?[;,.]?\s*/,
    "",
  );
}

/** Account-wide posture line across the active (non-coming-soon) pillars. */
export function overallPosture(pillars: PillarRollup[]): Posture {
  const active = pillars.filter((p) => !p.comingSoon);
  const totalCritical = active.reduce(
    (sum, p) => sum + p.agents.reduce((s, a) => s + critOf(a), 0),
    0,
  );
  const status = worstStatus(active.map((p) => p.status));
  const allAgentsRan = active.every((p) => p.agents.every((a) => a.regionRuns.length > 0));
  const allAgentsVerified = active.every((p) => p.agents.every((a) => !hasUnverifiedCheck(a.regionRuns)));
  let headline: string;
  if (totalCritical > 0) headline = `Action needed, ${totalCritical} critical open`;
  else if (status === "failed") headline = "Scan issues, review failed runs";
  else if (status === "attention") headline = "Some attention needed";
  // "All clear" is a claim about the whole fleet, and a fleet with an agent that has never run
  // has not been cleared, it has been partly looked at. This headline is also what the weekly
  // brief hands the model as `posture` (lib/brief-narrative.ts), so a wrong word here becomes
  // prose. The other branches need no guard: they are already true whether or not every agent ran.
  else if (status === "healthy") {
    // Verification (#903) comes after the never-run branch, which is the broader gap. It reads only
    // run data, so unlike currency it cannot make the brief's cached prose go stale on the clock.
    headline = !allAgentsRan
      ? "Nothing critical, but not every agent has run"
      : !allAgentsVerified
        ? "Nothing critical, but some checks could not run"
        : "All clear";
  } else headline = "No scan data yet";
  return { status, totalCritical, headline, allAgentsRan };
}
