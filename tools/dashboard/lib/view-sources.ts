// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { loadAgentsFull } from "@/lib/agent-runs";
import { discoverAgents } from "@/lib/discover";
import { buildAgentView, type AgentView, type AgentViewFull } from "@/lib/pillars";
import type { AccountContext } from "@/lib/aws/client";

/**
 * Both view tiers as thunks, for a caller that does not yet know which one it needs (#243).
 *
 * The weekly report is the case this exists for: whether it needs parsed finding bodies at all
 * depends on whether this week's brief is already cached, and that cannot be known until the
 * header tier has produced a dataVersion to compare against. Handing ensureReport an
 * already-loaded array would force the expensive answer before the cheap question was asked.
 *
 * Each thunk memoizes, so a caller that invokes a tier more than once pays for it once.
 *
 * Deliberately NOT in lib/load-views.ts, even though that is where the eager loaders live: that
 * module resolves the REQUEST (tenant, cookies, `@/lib/tenancy/request-context`), and the sweep's prewarm has no
 * request. Importing it from there pulled the whole request stack into a background job.
 */
export interface ViewSources {
  headers(): Promise<AgentView[]>;
  full(): Promise<AgentViewFull[]>;
}

export function viewSourcesFor(ctx: AccountContext): ViewSources {
  let headers: Promise<AgentView[]> | undefined;
  let full: Promise<AgentViewFull[]> | undefined;
  return {
    headers: () => (headers ??= discoverAgents(ctx).then((a) => a.map(buildAgentView))),
    full: () => (full ??= loadAgentsFull(ctx).then((a) => a.map(buildAgentView))),
  };
}
