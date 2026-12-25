// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { buildGettingStarted, type GettingStartedView } from "./getting-started";

/**
 * Gather the live inputs for the Getting started card and derive its view.
 *
 * The decision logic lives in buildGettingStarted (pure, unit-tested); this is only
 * the server-side gathering, kept in one place so every page that shows the card
 * agrees on what the inputs are. resolveTenant is cache()-memoized per request and
 * every caller has already resolved the tenant, so it costs nothing here.
 *
 * `hasRuns` is the caller's, because a page already knows whether it has views.
 */
export async function loadGettingStarted(
  tenantId: string,
  hasRuns: boolean,
): Promise<GettingStartedView | null> {
  const tenant = await resolveTenant();
  const accountCount = await getAccountsRepo().countActiveOrPending(tenantId);
  return buildGettingStarted({
    role: tenant.role,
    accountCount,
    hasRuns,
  });
}
