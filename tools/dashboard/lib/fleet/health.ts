// SPDX-License-Identifier: Apache-2.0
// Pure fleet-health model for the connected-account management surface.
// No I/O. Consumes AgentSummary (from discoverAgents) + a clock; never iterates findings[].
import type { AgentSummary } from "@/lib/discover";
import { agentDef, representativeRun } from "@/lib/pillars";
import { compareVersions } from "./version";
import { LATEST_ARTIFACT_VERSION } from "@/lib/onboarding/launch-url";
import { cadenceForExpression, parseCron } from "@/lib/fleet/schedule";
import type { RunStatus, SeverityCounts } from "@/lib/schema/findings";
import type { InferenceFinding, LlmStatus } from "./inference-health";
import { isPaused, isStale, shortestEnabledIntervalMs, type AgentRuleView } from "./currency";

// Moved to ./currency.ts (#788), so the Overview's healthy treatment and this row share one
// staleness rule. Re-exported so existing importers keep working.
export { cadenceIntervalMs, shortestEnabledIntervalMs, STALE_FACTOR } from "./currency";
export type { AgentRuleView } from "./currency";

export interface AgentHealthRow {
  agentId: string;
  displayName: string;
  operational: OperationalStatus;
  deployed: boolean;
  paused: boolean;
  scheduleSummary: string;
  deployedVersion: string | null;
  artifactVersion: string | null;
  upgradeAvailable: boolean;
  lastRunAgeMs: number | null;
  lastRunLabel: string;
  lastError: string | null;
  /** `metrics.llm_status` from this agent's representative run; null on a pre-provenance run or
   *  no run at all. Carried on the row so the account roll-up needs no second read (#preflight). */
  llmStatus: LlmStatus;
  attention: boolean;
  rules: AgentRuleView[];
}

export type AccountBadge = "ok" | "attention" | "disconnected" | "upgrade";

const DAY = 86_400_000;

const DOW: Record<string, string> = {
  MON: "Mon", TUE: "Tue", WED: "Wed", THU: "Thu", FRI: "Fri", SAT: "Sat", SUN: "Sun",
};

/** What `scheduleSummary` reads when there is no schedule to describe. Exported so a consumer
 *  that has to recognise the absent case (the Fleet cards, which suppress their cadence line
 *  rather than render "Runs no schedule") tests against this rather than its own copy of the
 *  string. */
export const NO_SCHEDULE = "no schedule";

/** Short human phrase for an EventBridge schedule expression. */
export function humanizeSchedule(expr: string | undefined): string {
  if (!expr) return NO_SCHEDULE;
  const rate = expr.match(/^rate\((\d+)\s+(minute|minutes|hour|hours|day|days)\)$/);
  if (rate) return `every ${rate[1]} ${rate[2]}`;
  const cadence = cadenceForExpression(expr);
  if (cadence === "weekly") {
    const dow = parseCron(expr)?.dayOfWeek ?? "";
    return `weekly (${DOW[dow] ?? dow})`;
  }
  if (cadence === "custom") return expr;
  return cadence; // "daily" | "monthly"
}

/** Human "just now" / "5m ago" / "3h ago" / "2d ago" / "never". */
export function formatAge(ms: number | null): string {
  if (ms === null) return "never";
  if (ms < 60_000) return "just now";
  if (ms < 3_600_000) return `${Math.floor(ms / 60_000)}m ago`;
  if (ms < DAY) return `${Math.floor(ms / 3_600_000)}h ago`;
  return `${Math.floor(ms / DAY)}d ago`;
}

export type OperationalStatus =
  | "not_deployed" | "unreadable" | "paused" | "pending" | "failed" | "partial" | "stale" | "ok";

/**
 * Operational health of an agent. Deliberately takes NO findings-severity input.
 *
 * `readFailed` (#535) is decided before everything a run would tell us, because a failed read
 * leaves `hasRun` false and would otherwise read as `pending`, which is deliberately not
 * attention. It also outranks `paused`: a paused schedule does not explain findings we cannot read.
 */
export function operationalStatus(x: {
  deployed: boolean;
  paused: boolean;
  hasRun: boolean;
  runStatus: RunStatus | null;
  stale: boolean;
  readFailed: boolean;
}): OperationalStatus {
  if (!x.deployed) return "not_deployed";
  if (x.readFailed) return "unreadable";
  if (x.paused) return "paused";
  if (!x.hasRun) return "pending";
  if (x.runStatus === "failure") return "failed";
  if (x.runStatus === "partial") return "partial";
  if (x.stale) return "stale";
  return "ok";
}

/** Age in ms of a run's start, or null if absent/unparseable. */
function ageOf(run: { run_started_at: string } | undefined, nowMs: number): number | null {
  if (!run) return null;
  const started = new Date(run.run_started_at).getTime();
  return Number.isFinite(started) ? Math.max(0, nowMs - started) : null;
}

function errorOf(
  run: { run_status: RunStatus; run_error?: string | null } | null | undefined,
): string | null {
  if (!run || run.run_status === "success") return null;
  return run.run_error ?? `run ${run.run_status}`;
}

export function buildAgentHealth(s: AgentSummary, nowMs: number): AgentHealthRow {
  const def = agentDef(s.agent_id);
  const lastRun = representativeRun(s.region_runs);
  const deployed = s.lambda.exists;

  const enabled = s.schedules.filter((r) => r.state === "ENABLED");
  const paused = isPaused(s.schedules);
  const pick = enabled[0] ?? s.schedules[0];
  const scheduleSummary = pick ? humanizeSchedule(pick.schedule_expression) : NO_SCHEDULE;

  const rules: AgentRuleView[] = s.schedules.map((r) => ({
    name: r.name,
    scheduleExpression: r.schedule_expression ?? null,
    enabled: r.state === "ENABLED",
  }));

  const lastRunAgeMs = ageOf(lastRun ?? undefined, nowMs);
  const lastError = errorOf(lastRun);
  const llmStatus = lastRun?.metrics?.llm_status ?? null;

  const intervalMs = shortestEnabledIntervalMs(rules);
  const stale = isStale(lastRunAgeMs, intervalMs);

  const operational = operationalStatus({
    deployed,
    paused,
    hasRun: lastRun !== null,
    runStatus: lastRun?.run_status ?? null,
    stale,
    readFailed: s.runs_read_failed,
  });
  const attention = operational !== "ok" && operational !== "pending";

  // Every account is deployed by the CFN template, so its version is a CFN ArtifactVersion and is
  // comparable to LATEST_ARTIFACT_VERSION. "unknown" does NOT mean current: a deployment made
  // before the version env existed has no ARTIFACT_VERSION at all, reads as unknown, and genuinely
  // does need upgrading, which the tests pin.
  const versionState = compareVersions(s.artifact_version, LATEST_ARTIFACT_VERSION);
  const upgradeAvailable = deployed && versionState !== "current";

  return {
    agentId: s.agent_id,
    displayName: def.displayName,
    operational,
    deployed,
    paused,
    scheduleSummary,
    deployedVersion: s.agent_version,
    artifactVersion: s.artifact_version,
    upgradeAvailable,
    lastRunAgeMs,
    lastRunLabel: formatAge(lastRunAgeMs),
    lastError,
    llmStatus,
    attention,
    rules,
  };
}

/**
 * `inference` rolls up to "attention", never "disconnected": the account works and its findings
 * are still delivered, they are just weaker than the customer thinks. Ranking it as an outage
 * would teach people to ignore the badge that means one.
 */
export function rollupAccountBadge(
  rows: AgentHealthRow[],
  inference: InferenceFinding | null = null,
): AccountBadge {
  if (rows.length === 0 || !rows.some((r) => r.deployed)) return "disconnected";
  if (rows.some((r) => r.attention) || inference) return "attention";
  if (rows.some((r) => r.upgradeAvailable)) return "upgrade";
  return "ok";
}

/**
 * One clause of the roll-up under an account's name. The card joins the clauses with " · " and
 * colours each by `tone`, which is why this is a list and not one string (#787): a single string
 * left "3 critical, 12 high findings" styled exactly like "9 agents".
 */
export interface SummaryPart {
  text: string;
  tone: "muted" | "attention" | "risk";
}

/** The summary for an account we could not reach at all. One definition, so the card's fallback
 *  (an account whose health row was dropped) and disconnectedHealth() cannot drift apart. */
export function unreachableSummary(): SummaryPart[] {
  return [{ text: "can't reach this account", tone: "muted" }];
}

/**
 * The roll-up under an account's name.
 *
 * Deliberately claims nothing about health. A disconnected account and a spotless one both arrive
 * with zero counts, so a clause like "all clear" here would be a false claim on the former; the
 * account badge is what distinguishes them. Findings are named only when there are some, which
 * means silence covers both "none" and "we could not look", and that is the safe direction.
 *
 * An agent whose runs could not be read gets its own clause (#535), and is left out of the
 * attention count so the two clauses never count the same agent twice. It never contributes "no
 * scans yet" either: we could not look, so we do not know.
 */
export function accountSummaryParts(rows: AgentHealthRow[], severity: SeverityCounts): SummaryPart[] {
  const muted = (text: string): SummaryPart => ({ text, tone: "muted" });
  const n = rows.length;
  const parts = [muted(`${n} agent${n === 1 ? "" : "s"}`)];

  const unreadable = rows.filter((r) => r.operational === "unreadable").length;
  const needing = rows.filter((r) => r.attention && r.operational !== "unreadable").length;
  if (needing > 0) parts.push(muted(`${needing} need${needing === 1 ? "s" : ""} attention`));
  if (unreadable > 0) {
    parts.push({
      text: `findings unreadable for ${unreadable} agent${unreadable === 1 ? "" : "s"}`,
      tone: "attention",
    });
  }

  const ages = rows.map((r) => r.lastRunAgeMs).filter((a): a is number => a !== null);
  if (ages.length > 0) parts.push(muted(`last scan ${formatAge(Math.min(...ages))}`));
  else if (unreadable === 0) parts.push(muted("no scans yet"));

  // Critical and high only, matching what deriveAgentStatus and the practice ring already count
  // toward risk. Medium and below are real findings but are not what an account owner scanning a
  // list of accounts is looking for.
  const risk: string[] = [];
  if (severity.critical > 0) risk.push(`${severity.critical} critical`);
  if (severity.high > 0) risk.push(`${severity.high} high`);
  if (risk.length > 0) parts.push({ text: `${risk.join(", ")} findings`, tone: "risk" });

  return parts;
}

export interface FleetVersionSummary {
  /** The shared (or majority) deployed version; null only if no agent is deployed. */
  version: string | null;
  /** True if deployed agents span more than one version. */
  mixed: boolean;
  /** agentIds whose version differs from `version` (only populated when mixed). */
  exceptions: string[];
  upgradeAvailable: boolean;
}

/** Fleet-wide version rollup for the table header (moves Version out of per-row cells). */
export function fleetVersionSummary(rows: AgentHealthRow[]): FleetVersionSummary {
  const deployed = rows.filter((r) => r.deployed);
  const upgradeAvailable = rows.some((r) => r.upgradeAvailable);
  if (deployed.length === 0) {
    return { version: null, mixed: false, exceptions: [], upgradeAvailable };
  }

  const ver = (r: AgentHealthRow) => r.artifactVersion ?? "unknown";
  const counts = new Map<string, number>();
  for (const r of deployed) counts.set(ver(r), (counts.get(ver(r)) ?? 0) + 1);
  // deployed.length > 0 is guaranteed by the early return above, so deployed[0] is always
  // defined; the non-null assertion is needed only to satisfy noUncheckedIndexedAccess.
  let majority = ver(deployed[0]!);
  for (const [v, c] of counts) if (c > (counts.get(majority) ?? 0)) majority = v;

  const mixed = counts.size > 1;
  const exceptions = mixed ? deployed.filter((r) => ver(r) !== majority).map((r) => r.agentId) : [];
  return { version: majority, mixed, exceptions, upgradeAvailable };
}
