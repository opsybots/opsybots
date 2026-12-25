// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { AGENT_SCAN_MODES } from "@/lib/agents.generated";

/**
 * NO agent declares scan modes, and re-adding one is a decision that must be made deliberately
 * (#359).
 *
 * security-scanner used to. It was one Lambda behind two schedules, a daily pass over 10 of its
 * 17 checks and a weekly pass over all of them. The read path never learned about that:
 * `latestRunPerRegion` (lib/pillars.ts) collapses an agent to its newest run per region,
 * comparing `run_started_at` and nothing else, and `aggregateAgentRuns` sums the result. So the
 * daily 10-check run sat in front of the weekly 17-check one for six days in seven, and every
 * aggregate surface (Overview, pillars, findings, posture, stance, both briefs) reported the
 * narrow run as the agent's whole security posture. That could report ZERO findings while real ones
 * sat in the weekly run, whenever they all lived in the checks the daily pass skipped.
 *
 * #310 saw this and added a per-tier breakdown to ONE page, correctly declining to widen
 * `region_runs` to one run per (region, mode) because `aggregateAgentRuns` sums unconditionally
 * and would then double-count. What it could not do was give the aggregate path a better answer,
 * so the aggregate path kept the misleading one.
 *
 * This test is the guard, and it is deliberately a whole-registry assertion rather than a
 * per-agent one: the trap is not specific to security-scanner, it is structural in any agent
 * whose runs differ in coverage. If you add an entry here you must FIRST make
 * `latestRunPerRegion` mode-aware without double-counting. Deleting this test is not that.
 */
describe("AGENT_SCAN_MODES", () => {
  it("is empty: no agent has runs that differ in coverage", () => {
    expect(Object.keys(AGENT_SCAN_MODES)).toEqual([]);
  });
});
