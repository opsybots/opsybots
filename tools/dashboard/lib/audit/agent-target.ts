// SPDX-License-Identifier: Apache-2.0
import { AGENT_PILLARS } from "@/lib/agents.generated";
import type { TargetRef } from "./actions";

/**
 * The audit target for an event about one agent, labelled so the Activity view reads "ran Cost
 * Watchdog on Production" rather than a bare verb, and the export's target cell names it.
 *
 * The label is the agent's display name from the registry, plus the connected account's name when
 * the caller has read it (one agent runs per account, so the name alone is ambiguous). The gate
 * records a denial before the account is read, so that row names the agent alone.
 *
 * Only a registry name ever becomes label text: the id reaches the gate straight from the client
 * and is written on a denial before anything has checked it, so an id the registry does not know
 * gets no label (the view then reads the row through its untargeted verb) rather than echoing the
 * raw id into a sentence shown to customers.
 */
export function agentTarget(agentId: string, accountLabel?: string): TargetRef {
  const name = Object.hasOwn(AGENT_PILLARS, agentId) ? AGENT_PILLARS[agentId]?.displayName : undefined;
  if (!name) return { type: "agent", id: agentId };
  return { type: "agent", id: agentId, label: accountLabel ? `${name} on ${accountLabel}` : name };
}
