// SPDX-License-Identifier: Apache-2.0
import { AGENT_PILLARS } from "@/lib/agents.generated";
import { agentDef } from "@/lib/pillars";

const ECHO_MAX = 64;

/** A value the caller sent, cut so it can be echoed back. */
export const cut = (v: string): string => (v.length > ECHO_MAX ? v.slice(0, ECHO_MAX) : v);

export const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** "A", "A and B", "A, B and C". */
export function joinNames(xs: string[]): string {
  return xs.length <= 1 ? (xs[0] ?? "") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`;
}

/** Whether an agent ID is one we ship, so it is safe to name. Text from the account is not. */
export const known = (id: string): boolean => Object.hasOwn(AGENT_PILLARS, id);

/** The display name of a known agent, otherwise a fixed phrase. For the start of a sentence. */
export const who = (id: string): string =>
  known(id) ? agentDef(id).displayName : "An unrecognized agent";

/** The same, for the middle of a sentence. */
export const whoMid = (id: string): string =>
  known(id) ? agentDef(id).displayName : "an unrecognized agent";
