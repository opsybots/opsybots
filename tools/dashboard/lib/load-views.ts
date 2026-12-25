// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { resolveRequestContext } from "@/lib/tenancy/request-context";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { discoverAgents } from "@/lib/discover";
import { buildAgentView, type AgentView } from "@/lib/pillars";
import type { AccountContext } from "@/lib/aws/client";

export interface LoadedViews {
  ctx: AccountContext;
  tenantId: string;
  // Header tier: run summaries only. Everything the Overview renders comes from these (see the
  // AgentView doc comment in lib/pillars.ts), so it never pays to parse a finding body.
  views: AgentView[];
  now: Date;
}

/**
 * Context, tenant, and now, with no S3 read at all. Exported so a caller that may not need
 * either tier of views (for example the report-by-date page, which only needs full views for
 * the current week) can decide that first and skip the load entirely.
 */
export async function loadShell(): Promise<Omit<LoadedViews, "views">> {
  const ctx = await resolveRequestContext();
  const tenant = await resolveTenant();
  return { ctx, tenantId: tenant.tenantId, now: new Date() };
}

/** Shared server-side load for the Overview. May throw AwsAccessError (callers wrap in their
 *  own try/catch and render the banner). */
export async function loadTenantViews(): Promise<LoadedViews> {
  const shell = await loadShell();
  const views = (await discoverAgents(shell.ctx)).map(buildAgentView);
  return { ...shell, views };
}

// There is deliberately NO eager full-tier equivalent of loadTenantViews. The weekly report was
// its only caller and #243 made it lazy, so anything wanting finding bodies goes through
// lib/view-sources.ts, whose thunk is only invoked on the branch that actually reads them.
