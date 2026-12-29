// SPDX-License-Identifier: Apache-2.0
// Exact filter counts without shipping the findings. Pure, no I/O; safe to import from
// client code.
//
// The findings list is capped, so the client cannot count what it does not hold. The six
// dimensions here are exactly the six predicates applyFilters supports, so any filter
// combination is answerable by summing the matching cells. Cell count is bounded by distinct
// tuples (a few hundred in practice), not by finding count.
//
// If a seventh filter is ever added to applyFilters, it MUST be added here as a seventh dimension
// or the summary bar silently starts counting findings the list is hiding.

import type { Severity, ActionType } from "@/lib/schema/findings";
import type { AggregatedFinding, FindingFilters, FindingsSummary } from "@/lib/all-findings";
import { isInformational, isSuppressed } from "@/lib/findings";

export interface HistogramCell {
  /** Index into FilterHistogram.agents. */
  a: number;
  /** Index into FilterHistogram.regions. */
  r: number;
  s: Severity;
  /** isSuppressed, matching applyFilters. Partially-suppressed is NOT suppressed. */
  sup: boolean;
  at: ActionType;
  /** isInformational. Not readable off `s`: an accepted finding is stored as info too. */
  info: boolean;
  n: number;
}

export interface FilterHistogram {
  agents: string[];
  regions: string[];
  cells: HistogramCell[];
}

export function buildHistogram(findings: AggregatedFinding[]): FilterHistogram {
  const agents: string[] = [];
  const regions: string[] = [];
  const agentIdx = new Map<string, number>();
  const regionIdx = new Map<string, number>();
  const cells = new Map<string, HistogramCell>();

  for (const f of findings) {
    let a = agentIdx.get(f.agentId);
    if (a === undefined) {
      a = agents.push(f.agentId) - 1;
      agentIdx.set(f.agentId, a);
    }
    let r = regionIdx.get(f.region);
    if (r === undefined) {
      r = regions.push(f.region) - 1;
      regionIdx.set(f.region, r);
    }
    const sup = isSuppressed(f);
    const at = f.recommendation.action_type;
    const info = isInformational(f);
    const key = `${a}|${r}|${f.severity}|${sup ? 1 : 0}|${at}|${info ? 1 : 0}`;
    const cell = cells.get(key);
    if (cell) cell.n++;
    else cells.set(key, { a, r, s: f.severity, sup, at, info, n: 1 });
  }

  return { agents, regions, cells: Array.from(cells.values()) };
}

/**
 * Counts for one filter combination, computed over the COMPLETE set the histogram was built
 * from. Mirrors applyFilters predicate for predicate; the two must not drift.
 */
export function summaryFromHistogram(
  h: FilterHistogram,
  filters: FindingFilters,
): FindingsSummary {
  const severityCounts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const agents = new Set<string>();
  const regions = new Set<string>();
  let total = 0;
  let informational = 0;

  for (const c of h.cells) {
    const agentId = h.agents[c.a]!;
    const region = h.regions[c.r]!;
    if (filters.agent && agentId !== filters.agent) continue;
    if (filters.region && region !== filters.region) continue;
    if (filters.severity && c.s !== filters.severity) continue;
    if (!filters.showSuppressed && c.sup) continue;
    if (filters.focus === "actionable" && c.at === "informational") continue;
    if (filters.hideInfo && c.info) continue;
    total += c.n;
    if (c.info) informational += c.n;
    severityCounts[c.s] += c.n;
    agents.add(agentId);
    regions.add(region);
  }

  return { total, informational, severityCounts, agentCount: agents.size, regionCount: regions.size };
}
