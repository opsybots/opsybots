// SPDX-License-Identifier: Apache-2.0
import { AGENT_PILLARS } from "./agents.generated";

/**
 * Whether `id` is one of the product's agents. The actions that start, pause or schedule an agent check it,
 * because the id becomes part of a schedule's name: without the check, an id that is empty, or that names
 * something else sharing the prefix, reaches more than one agent.
 */
export function isAgentId(id: string): boolean {
  return Object.hasOwn(AGENT_PILLARS, id);
}

/**
 * Whether `id` is safe to put in an S3 key. For suppressions, where an agent newer than this dashboard is
 * shown and can be suppressed like any other.
 */
export function isAgentIdShaped(id: string): boolean {
  return /^[a-z][a-z0-9-]{0,62}$/.test(id);
}
