// SPDX-License-Identifier: Apache-2.0
import type { RunHeader } from "@/lib/schema/findings";
import type { ScheduleRule } from "@/lib/aws/eventbridge";
import { ONBOARDING_AGENTS_DATA } from "@/lib/agents.generated";
import { agentDef, representativeRun } from "@/lib/pillars";
import { currencyGap } from "@/lib/fleet/currency";
import { deployedRegions } from "@/lib/agent-runs";
import { isAwsRegion } from "@/lib/aws-region";
import { cmp, who, whoMid } from "./text";

export interface ScannedAgent {
  agentId: string;
  regionRuns: RunHeader[];
  readFailed: boolean;
  /** The agent's function or schedule read failed, so `lambda` and `schedules` are fallbacks. */
  stateReadFailed: boolean;
  schedules: ScheduleRule[];
  /** `regions` is the function's REGIONS setting, a comma-separated list. */
  lambda: { exists: boolean; regions?: string };
}

export interface NotVerified {
  check: string;
  regions: string[];
  refused: string[];
  /** The check reads fail in at least one region, so what it could not read may add to the gap. */
  found_a_gap: boolean;
}

export interface ScanRow {
  agent: string;
  name: string;
  regions: string[];
  /** Oldest and newest of the latest run in each region, ISO, or null with no run. */
  last_run_oldest: string | null;
  last_run_newest: string | null;
  result: "unreadable" | "never_run" | "failed" | "partial" | "complete"; // the worst, in this order
  not_verified: NotVerified[];
}

export interface ScanReport {
  scans: ScanRow[];
  warnings: string[];
  regions: string[];
}

/**
 * These two scan the whole account in one run and always record us-east-1, whatever REGIONS the
 * stack gives them (iam-auditor still carries it for its Access Analyzer check). Holding them to
 * the per-region coverage rule would warn about their other regions forever, and their region says
 * nothing about where the account has resources.
 */
export const ACCOUNT_WIDE_AGENTS = new Set(["iam-auditor", "commitment-scanner"]);

// Warnings hold only our own words. Text that came from the account (an agent id, a region) is
// named only when it is one we know, and otherwise by a fixed phrase. The rows keep the raw values.
const region = (r: string): string => (isAwsRegion(r) ? r : "one region");

const sorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort(cmp);
const ms = (iso: string): number => new Date(iso).getTime();

/** The UTC day of a run start, YYYY-MM-DD, or null when the time does not parse. */
function day(iso: string): string | null {
  const t = ms(iso);
  return Number.isFinite(t) ? new Date(t).toISOString().slice(0, 10) : null;
}

/** "Its last scan was on D." or, when the regions' latest runs fall on different days, the range. */
function lastScan(runs: RunHeader[]): string {
  const days = sorted(runs.map((r) => day(r.run_started_at)).filter((d): d is string => d !== null));
  if (days.length === 0) return "Its last scan was on an unknown date.";
  const [first, last] = [days[0]!, days[days.length - 1]!];
  return first === last
    ? `Its last scan was on ${first}.`
    : `Its last scans were between ${first} and ${last}, depending on the region.`;
}

function notVerifiedRows(runs: RunHeader[]): NotVerified[] {
  const rows = new Map<string, { regions: Set<string>; refused: Set<string>; gap: boolean }>();
  for (const r of runs) {
    for (const c of r.checks ?? []) {
      const refused = Object.entries(c.unread ?? {}).filter(([, n]) => n >= 1);
      const e = rows.get(c.name) ?? { regions: new Set(), refused: new Set(), gap: false };
      if (c.status === "fail") e.gap = true;
      if (c.status === "error" || refused.length > 0) {
        e.regions.add(r.scope.aws_region);
        refused.forEach(([k]) => e.refused.add(k));
      }
      rows.set(c.name, e);
    }
  }
  return [...rows.entries()]
    .filter(([, e]) => e.regions.size > 0)
    .sort(([x], [y]) => cmp(x, y))
    .map(([check, e]) => ({
      check,
      regions: sorted(e.regions),
      refused: sorted(e.refused),
      found_a_gap: e.gap,
    }));
}

/**
 * Whether this one run has a check that explains why it is not complete: one that errored, or one
 * of any status that was refused an AWS read. `hasUnverifiedCheck` in lib/check-coverage.ts takes
 * every region's run and counts only a check that errored.
 */
function runHasUnverifiedCheck(run: RunHeader): boolean {
  return notVerifiedRows([run]).length > 0;
}

/** An old agent version records no checks, or no record of the reads AWS refused. */
function recordsNoRefusals(runs: RunHeader[]): boolean {
  return runs.some((r) => r.checks == null || r.checks.some((c) => c.unread == null));
}

function resultOf(a: ScannedAgent, notVerified: NotVerified[]): ScanRow["result"] {
  const runs = a.regionRuns;
  if (a.readFailed) return "unreadable";
  if (runs.length === 0) return "never_run";
  if (runs.some((r) => r.run_status === "failure")) return "failed";
  if (notVerified.length > 0 || runs.some((r) => r.run_status === "partial")) return "partial";
  return "complete";
}

/** The lines about how far the scan itself got. */
function scanLines(a: ScannedAgent, notVerified: NotVerified[]): string[] {
  const name = who(a.agentId);
  const runs = a.regionRuns;
  const out: string[] = [];
  if (a.readFailed) {
    return [`Could not read ${whoMid(a.agentId)}'s results, so nothing here covers what it checks.`];
  }
  if (runs.length === 0) return [`${name} has not run in this account yet.`];
  for (const r of sorted(runs.filter((x) => x.run_status === "failure").map((x) => region(x.scope.aws_region)))) {
    out.push(`${name}'s last scan of ${r} failed.`);
  }
  const plain = notVerified.filter((n) => !n.found_a_gap).length;
  const gap = notVerified.filter((n) => n.found_a_gap).length;
  if (plain > 0) out.push(`${name} could not verify ${plain} of its checks. See not_verified.`);
  if (gap > 0) {
    out.push(
      `${name} could not read everything for ${gap} of its checks that found a gap, so there may be more to it. See not_verified.`,
    );
  }
  for (const r of sorted(
    runs.filter((x) => x.run_status === "partial" && !runHasUnverifiedCheck(x)).map((x) => region(x.scope.aws_region)),
  )) {
    out.push(`${name}'s last scan of ${r} was incomplete.`);
  }
  if (recordsNoRefusals(runs)) {
    out.push(
      `${name} runs an older version that does not record which reads AWS refused, so a check it passed may be incomplete.`,
    );
  }
  return out;
}

/** The lines about whether the agent is still running, so whether its results are current. */
function currencyLines(a: ScannedAgent, now: Date): string[] {
  const name = who(a.agentId);
  const runs = a.regionRuns;
  if (a.stateReadFailed) {
    return [
      `Could not check whether ${whoMid(a.agentId)} still runs on its schedule, so its results may be old.` +
        (runs.length > 0 ? ` ${lastScan(runs)}` : ""),
    ];
  }
  if (a.readFailed || runs.length === 0) return [];
  const gaps = runs.map((r) => ({
    r,
    gap: currencyGap(
      { lambda: a.lambda, schedules: a.schedules, lastRunAt: r.run_started_at },
      now.getTime(),
    ),
  }));
  // Not deployed and paused are about the agent, the same for every region. Stale is per region.
  if (gaps.some((g) => g.gap === "not_deployed")) {
    return [`${name} is no longer deployed. ${lastScan(runs)}`];
  }
  if (gaps.some((g) => g.gap === "paused")) return [`${name} is paused. ${lastScan(runs)}`];
  if (a.schedules.length === 0) {
    return [`${name} has no schedule, so nothing will refresh its results. ${lastScan(runs)}`];
  }
  return gaps
    .filter((g) => g.gap === "stale")
    .sort((x, y) => cmp(x.r.scope.aws_region, y.r.scope.aws_region))
    .map(
      (g) =>
        `${name} last scanned ${region(g.r.scope.aws_region)} on ${day(g.r.run_started_at) ?? "an unknown date"}, longer ago than its schedule.`,
    );
}

/** A region the agent should cover and has no recent run for. */
function coverageLines(a: ScannedAgent): string[] {
  if (a.readFailed || a.regionRuns.length === 0 || ACCOUNT_WIDE_AGENTS.has(a.agentId)) return [];
  const covered = new Set(a.regionRuns.map((r) => r.scope.aws_region));
  return deployedRegions(a.lambda.regions)
    .filter((r) => !covered.has(r))
    .map((r) => `No recent scan by ${whoMid(a.agentId)} covers ${region(r)}.`);
}

/**
 * What the scans of one account did and did not cover, so a caller can tell a clean account from
 * one nobody could read. Pure: `now` is given and the clock is never read. Rows and per-agent
 * warnings follow the agents' display names. The "no agent has scanned" line, when it applies,
 * comes before all of them, and the line naming agents with no row comes after.
 */
export function scanReport(
  agents: ScannedAgent[],
  enabledAgents: string[] | null,
  suppressionsUnread: string[],
  now: Date,
): ScanReport {
  const have = new Set(agents.map((a) => a.agentId));
  // An enabled agent that left no trace at all has never run. Unknown enabled set: say nothing.
  const missing: ScannedAgent[] = (enabledAgents ?? [])
    .filter((id) => !have.has(id))
    .map((agentId) => ({
      agentId,
      regionRuns: [],
      readFailed: false,
      stateReadFailed: false,
      schedules: [],
      lambda: { exists: true },
    }));
  const named = [...agents, ...missing]
    .map((a) => ({ a, name: agentDef(a.agentId).displayName }))
    .sort((x, y) => cmp(x.name, y.name) || cmp(x.a.agentId, y.a.agentId));

  const unreadSet = new Set(suppressionsUnread);
  const scans: ScanRow[] = [];
  const warnings: string[] = [];
  const regions = new Set<string>();

  for (const { a, name } of named) {
    const runs = a.regionRuns;
    const notVerified = notVerifiedRows(runs);
    const first = runs.reduce<RunHeader | null>(
      (best, r) => (best === null || ms(r.run_started_at) < ms(best.run_started_at) ? r : best),
      null,
    );
    const last = representativeRun(runs);

    if (!ACCOUNT_WIDE_AGENTS.has(a.agentId)) {
      runs.filter((r) => r.run_status !== "failure").forEach((r) => regions.add(r.scope.aws_region));
    }
    const unreadLine = unreadSet.has(a.agentId)
      ? [`Could not read which of ${whoMid(a.agentId)}'s findings are accepted, so those marks may be out of date.`]
      : [];
    warnings.push(
      ...new Set([...scanLines(a, notVerified), ...currencyLines(a, now), ...coverageLines(a), ...unreadLine]),
    );
    scans.push({
      agent: a.agentId,
      name,
      regions: sorted(runs.map((r) => r.scope.aws_region)),
      last_run_oldest: first ? first.run_started_at : null,
      last_run_newest: last ? last.run_started_at : null,
      result: resultOf(a, notVerified),
      not_verified: notVerified,
    });
  }

  const nobodyScanned = !agents.some((a) => a.regionRuns.length > 0 || a.readFailed);
  if (nobodyScanned) {
    warnings.unshift("No agent has scanned this account yet, so an empty list does not mean it is clean.");
  } else {
    const rowIds = new Set(scans.map((s) => s.agent));
    const silent = ONBOARDING_AGENTS_DATA.filter((d) => !rowIds.has(d.id))
      .map((d) => agentDef(d.id).displayName)
      .sort(cmp);
    if (silent.length > 0) {
      warnings.push(
        `No results from these agents, so nothing here covers what they check: ${silent.join(", ")}.`,
      );
    }
  }
  return { scans, warnings, regions: sorted(regions) };
}
