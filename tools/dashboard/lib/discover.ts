// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { loadAgents, type LoadedAgent } from "@/lib/agent-runs";
import { representativeRun } from "@/lib/pillars";
import { ambientContext, type AccountContext } from "@/lib/aws/client";
import type { LambdaState } from "@/lib/aws/lambda";
import type { ScheduleRule } from "@/lib/aws/eventbridge";
import type { RunHeader } from "@/lib/schema/findings";

export interface AgentSummary {
  agent_id: string;
  agent_version: string | null;
  artifact_version: string | null;
  region_runs: RunHeader[];
  /** LoadedAgent's flag: an empty `region_runs` that is a failed read, not an agent with no runs. */
  runs_read_failed: boolean;
  /** LoadedAgent's flag: the function or schedule read failed, so those fields are fallbacks. */
  state_read_failed: boolean;
  lambda: LambdaState;
  schedules: ScheduleRule[];
}

function toSummary(a: LoadedAgent): AgentSummary {
  return {
    agent_id: a.agent_id,
    agent_version: representativeRun(a.region_runs)?.agent_version ?? null,
    artifact_version: a.lambda.artifact_version ?? null,
    region_runs: a.region_runs,
    runs_read_failed: a.runs_read_failed,
    state_read_failed: a.state_read_failed,
    lambda: a.lambda,
    schedules: a.schedules,
  };
}

/**
 * Header tier. Every roll-up surface: Overview, /accounts, /schedule, posture, pillars, stance.
 * All of them render from aggregateAgentRuns, which reads only summary, scope and
 * run_started_at, so the run bodies were parsed and thrown away. Callers that genuinely need
 * findings[] go through loadAgentsFull instead, where the cost is visible.
 */
export async function discoverAgents(
  ctx: AccountContext = ambientContext(),
): Promise<AgentSummary[]> {
  return (await loadAgents(ctx)).map(toSummary);
}
