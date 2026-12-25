// SPDX-License-Identifier: Apache-2.0
// Pure run-list logic for the agent detail / run history page.
// No I/O. Operates on already-fetched AgentRun[].

import type { AgentRun } from "@/lib/schema/findings";

/** Unique AWS regions present across the runs, sorted ascending. */
export function availableRegions(runs: AgentRun[]): string[] {
  return Array.from(new Set(runs.map((r) => r.scope.aws_region))).sort();
}

/** Apply optional region and/or status equality filters. Omitted/empty = no constraint. */
export function filterRuns(
  runs: AgentRun[],
  filters: { region?: string; status?: string },
): AgentRun[] {
  return runs.filter((r) => {
    if (filters.region && r.scope.aws_region !== filters.region) return false;
    if (filters.status && r.run_status !== filters.status) return false;
    return true;
  });
}

/** New array sorted by run_started_at descending. Does not mutate the input. */
export function sortByStartedDesc(runs: AgentRun[]): AgentRun[] {
  return [...runs].sort(
    (a, b) =>
      new Date(b.run_started_at).getTime() - new Date(a.run_started_at).getTime(),
  );
}
