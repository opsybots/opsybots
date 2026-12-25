// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { readSuppressions } from "@/lib/aws/s3";
import { loadAgentsFull, type LoadedAgentFull } from "@/lib/agent-runs";
import type { Suppression } from "@/lib/schema/suppressions";
import type { AgentRef } from "@/lib/all-findings";
import { ambientContext, type AccountContext } from "@/lib/aws/client";

/**
 * The latest run per (agent x region) across all agents, at the full tier because /findings
 * renders findings[]. Shares one loader with discoverAgents so the two surfaces cannot drift
 * on what "latest run per region" means.
 *
 * Failure semantics preserved: a listAgentIds failure propagates (the page renders an
 * ErrorBanner); a single agent's list or fetch failure is swallowed inside the loader so the
 * rest of the account still renders.
 */
export async function gatherLatestFindings(
  ctx: AccountContext = ambientContext(),
): Promise<AgentRef[]> {
  return (await loadLatestFindings(ctx)).runs;
}

/**
 * The same load, but it also returns every agent, so a caller can see which agents' runs could
 * not be read (`runs_read_failed`). The flat list drops such an agent without a trace.
 */
export async function loadLatestFindings(
  ctx: AccountContext = ambientContext(),
): Promise<{ runs: AgentRef[]; agents: LoadedAgentFull[] }> {
  const agents = await loadAgentsFull(ctx);
  const runs = agents.flatMap((a) => a.region_runs.map((run) => ({ agentId: a.agent_id, run })));
  return { runs, agents };
}

/**
 * Each agent's suppressions, keyed by agentId, for the display-time overlay.
 * `null` = that agent's suppressions.json read FAILED (AccessDenied etc.) → the overlay is
 * skipped for it (baked flags kept). An empty array = a legitimately empty/missing file
 * (readSuppressions returns EMPTY on NoSuchKey) → the authoritative overlay then reflects
 * deletions. Per-agent reads run in parallel.
 */
export async function gatherSuppressions(
  agentIds: string[],
  ctx: AccountContext = ambientContext(),
): Promise<Record<string, Suppression[] | null>> {
  const entries = await Promise.all(
    agentIds.map(async (agentId): Promise<[string, Suppression[] | null]> => {
      try {
        const file = await readSuppressions(agentId, ctx);
        return [agentId, file.suppressions];
      } catch {
        return [agentId, null];
      }
    }),
  );
  return Object.fromEntries(entries);
}
