// SPDX-License-Identifier: Apache-2.0
// Pure aggregation / filter / summary for the cross-agent findings view.
// No I/O. Operates on already-fetched AgentRun[]. Safe to import from client code
// (only depends on other pure modules).

import type { AgentRun, Finding, Severity, ActionType } from "@/lib/schema/findings";
import type { PillarId } from "@/lib/pillars";
import { agentDef } from "@/lib/pillars";
import { SEVERITY_ORDER, isInformational, isSuppressed } from "@/lib/findings";

/** A finding paired with the agent + run it came from. */
export type AggregatedFinding = Finding & {
  agentId: string;
  agentName: string;
  pillarId: PillarId | null; // forward hook for the deferred pillar filter (spec non-goal); not consumed yet
  region: string;
  /** The run this finding came from, so the detail action can resolve it on expand. */
  runId: string;
};

/** One agent's chosen run (latest per region). */
export interface AgentRef {
  agentId: string;
  run: AgentRun;
}

export interface AgentOption {
  id: string;
  name: string;
}

export interface FindingFilters {
  agent?: string; // agentId; undefined = all
  region?: string; // undefined = all
  severity?: Severity; // undefined = all
  showSuppressed: boolean;
  /** "actionable" keeps only manual_review / auto_remediable findings. */
  focus?: "actionable";
  /** Leaves out the informational ones (isInformational). The findings pages set it until asked. */
  hideInfo?: boolean;
}

export interface FindingsSummary {
  total: number;
  /** How many of `total` are informational, so a heading can count findings without them. */
  informational: number;
  severityCounts: Record<Severity, number>;
  agentCount: number;
  regionCount: number;
}

function sevRank(s: Severity): number {
  return SEVERITY_ORDER.indexOf(s);
}

/** The five fields the total ordering is defined over. A SlimFinding satisfies this too. */
export interface SortableFinding {
  severity: Severity;
  agentName: string;
  title: string;
  finding_id: string;
  region: string;
}

/**
 * The findings sort order: severity, then agent name, then title, then finding_id, then region.
 *
 * TOTAL, not merely deterministic: one agent's latest runs never hold the same finding_id twice
 * in one region, so this returns 0 only for a finding compared with itself. The region is there
 * for the short overlap after an agent's configured regions change, when an ID can be in two.
 * Keyset pagination (sliceAfter) depends on that, since a tie would make "strictly after"
 * ambiguous and could drop or repeat a row. The run id is deliberately NOT part of it: a newer
 * run landing between two pages would change it and bring the last row back.
 */
export function compareFindings(a: SortableFinding, b: SortableFinding): number {
  const r = sevRank(a.severity) - sevRank(b.severity);
  if (r !== 0) return r;
  const an = a.agentName.localeCompare(b.agentName);
  if (an !== 0) return an;
  const t = a.title.localeCompare(b.title);
  if (t !== 0) return t;
  const id = a.finding_id.localeCompare(b.finding_id);
  if (id !== 0) return id;
  return a.region.localeCompare(b.region);
}

/** The per-agent synthetic "suppressions active" info finding (see suppressions.py). */
export function isSuppressionNotice(f: Finding, agentId: string): boolean {
  return f.finding_id === `${agentId}-suppressions-active`;
}

/**
 * Flatten every run's findings, attach agent/pillar/region, drop synthetic
 * suppression notices, and sort deterministically (severity → agent name → title).
 */
export function aggregateFindings(runs: AgentRef[]): AggregatedFinding[] {
  const out: AggregatedFinding[] = [];
  for (const { agentId, run } of runs) {
    const def = agentDef(agentId);
    for (const f of run.findings) {
      if (isSuppressionNotice(f, agentId)) continue;
      out.push({
        ...f,
        agentId,
        agentName: def.displayName,
        pillarId: def.pillarId,
        region: f.resource.region ?? run.scope.aws_region,
        runId: run.run_id,
      });
    }
  }
  out.sort(compareFindings);
  return out;
}

/** The shape applyFilters actually reads. Both AggregatedFinding and SlimFinding satisfy it. */
export interface FilterableFinding {
  agentId: string;
  region: string;
  severity: Severity;
  recommendation: { action_type: ActionType };
  metadata?: Record<string, unknown> | null;
}

/** Apply agent/region/severity equality + suppressed visibility. Partially-suppressed always kept. */
export function applyFilters<T extends FilterableFinding>(
  findings: T[],
  filters: FindingFilters,
): T[] {
  return findings.filter((x) => {
    if (filters.agent && x.agentId !== filters.agent) return false;
    if (filters.region && x.region !== filters.region) return false;
    if (filters.severity && x.severity !== filters.severity) return false;
    if (!filters.showSuppressed && isSuppressed(x)) return false;
    if (filters.focus === "actionable" && x.recommendation.action_type === "informational") return false;
    if (filters.hideInfo && isInformational(x)) return false;
    return true;
  });
}

/**
 * Scope the complete set to a named list of findings.
 *
 * A SERVER-SIDE scope, applied before buildExplorerProps, not another `applyFilters` predicate:
 * the histogram (lib/findings-histogram.ts) has one dimension per predicate, and a filter without
 * a matching dimension makes the summary bar count findings the list is hiding. Same shape, and
 * the same reason, as findingsForPractice.
 *
 * An empty `ids` yields nothing, never everything. A scope that widened on bad input would leave
 * the page's own banner claiming a filter it is not applying.
 */
export function findingsByIds<T extends { finding_id: string }>(findings: T[], ids: string[]): T[] {
  if (ids.length === 0) return [];
  const wanted = new Set(ids);
  return findings.filter((f) => wanted.has(f.finding_id));
}

/** Counts over the given (already-filtered) list. */
export function summarize(findings: AggregatedFinding[]): FindingsSummary {
  const severityCounts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const agents = new Set<string>();
  const regions = new Set<string>();
  let informational = 0;
  for (const f of findings) {
    severityCounts[f.severity]++;
    if (isInformational(f)) informational++;
    agents.add(f.agentId);
    regions.add(f.region);
  }
  return {
    total: findings.length,
    informational,
    severityCounts,
    agentCount: agents.size,
    regionCount: regions.size,
  };
}

/** Max run_completed_at across the runs (data freshness). Null when empty. */
export function latestCompletedAt(runs: AgentRef[]): string | null {
  let max: string | null = null;
  for (const { run } of runs) {
    if (max === null || new Date(run.run_completed_at) > new Date(max)) {
      max = run.run_completed_at;
    }
  }
  return max;
}

/** Distinct agents present in the findings, sorted by display name. */
export function agentsPresent(findings: { agentId: string; agentName: string }[]): AgentOption[] {
  const map = new Map<string, string>();
  for (const f of findings) if (!map.has(f.agentId)) map.set(f.agentId, f.agentName);
  return Array.from(map, ([id, name]) => ({ id, name })).sort((a, b) => a.name.localeCompare(b.name));
}

/** Distinct regions present in the findings, sorted ascending. */
export function regionsPresent(findings: { region: string }[]): string[] {
  return Array.from(new Set(findings.map((f) => f.region))).sort();
}

/** Distinct severities present, ordered critical -> info (SEVERITY_ORDER). */
export function severitiesPresent(findings: { severity: Severity }[]): Severity[] {
  const set = new Set(findings.map((f) => f.severity));
  return SEVERITY_ORDER.filter((s) => set.has(s));
}
