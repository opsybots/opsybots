// SPDX-License-Identifier: Apache-2.0
import { NO_SCHEDULE, type AgentHealthRow } from "@/lib/fleet/health";

/** Cadence per agent id, for the Fleet grid.
 *
 * Takes `null` rather than requiring rows because the health load reaches the control plane and
 * AWS, and the grid it decorates loads only from S3. A tenant whose control plane cannot be read
 * still gets every card; the cards just carry no cadence line. Cadence is an enhancement here,
 * never a dependency.
 *
 * Only rows that genuinely describe a cadence the agent will honour are included, because the card
 * renders the value as "Runs <cadence>" and has no room to qualify it:
 *
 *  - `NO_SCHEDULE` ("no schedule") is a truthy string, so it read as "Runs no schedule".
 *  - A `paused` agent has rules and every one of them is disabled, and `scheduleSummary` then
 *    describes one of those disabled rules (`buildAgentHealth` falls back to `schedules[0]` when
 *    nothing is enabled), so the card promised a cadence that will not fire.
 *
 * Everything that survives is passed through EXACTLY as `humanizeSchedule` produced it. The
 * Schedules section on the same page prints the same field verbatim, so reshaping it here (the
 * card used to lowercase it) makes the card above disagree with the table below, and mangles the
 * two shapes that carry case: "weekly (Mon)" and a raw custom cron expression.
 */
export function cadenceByAgent(rows: AgentHealthRow[] | null): Record<string, string> {
  const out: Record<string, string> = {};
  for (const r of rows ?? []) {
    if (!r.scheduleSummary || r.scheduleSummary === NO_SCHEDULE || r.paused) continue;
    out[r.agentId] = r.scheduleSummary;
  }
  return out;
}
