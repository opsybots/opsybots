// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { cache } from "react";
import { cookies } from "next/headers";
import { clientsFor, type AccountContext } from "@/lib/aws/client";
import { emptySource } from "@/lib/aws/source";
import { config } from "@/lib/config";
import { contextForAccount } from "@/lib/multiaccount/context";
import { SELECTED_ACCOUNT_COOKIE } from "@/lib/multiaccount/cookie";
import { resolveTenant } from "./current-tenant";
import { makeAccountsRepo, type AccountsRepo } from "./accounts-repo";
import { getDb } from "./db";
import { kmsCrypto } from "./crypto";
import { isEmptyScope, type ViewerScope } from "@/lib/auth/viewer-scope";

// A tenant with no connected accounts, or a scoped member whose allowlist is empty, must NEVER
// fall through to the dashboard's own ambient findings bucket (cross-tenant exposure: "no accounts yet"
// is the default state of a fresh install, and disconnecting a scoped member's last
// granted account reaches that same state without anyone asking for it). Serve an empty
// source so the dashboard renders the connect-account empty state and touches no AWS.
let _empty: AccountContext | null = null;
function emptyContext(): AccountContext {
  if (_empty) return _empty;
  _empty = {
    accountId: null,
    label: "no accounts",
    region: config.region,
    resourcePrefix: config.resourcePrefix,
    bucket: "none",
    clients: clientsFor({ region: config.region }),
    source: emptySource(),
  };
  return _empty;
}

/** Testable core: resolve a context for an explicit tenant + selection. No cookies/AWS calls. */
export async function resolveContext(
  repo: AccountsRepo,
  tenantId: string,
  selectedAccountId: string | null,
  scope: ViewerScope,
): Promise<AccountContext> {
  // A scoped member with no accounts. Reachable WITHOUT anyone asking for it, by disconnecting
  // the last account they were granted, so it is checked before anything below can fall through.
  // Same destination as a tenant with no connections, and for the same reason — see the comment
  // on emptyContext above.
  if (isEmptyScope(scope)) return emptyContext();

  if (selectedAccountId) {
    const account = await repo.getForTenant(tenantId, selectedAccountId, scope);
    if (account) return contextForAccount(account);
    // stale cookie (account removed/disabled/NOW OUT OF SCOPE) → fall through to the default below
  }
  // No valid selection: default to the tenant's first active account. A tenant with
  // no active accounts gets the empty context (NOT the dashboard's own ambient bucket).
  const fallback = await repo.firstActiveForTenant(tenantId, scope);
  return fallback ? contextForAccount(fallback) : emptyContext();
}

/**
 * Request context: current tenant + cookie selection + datastore.
 *
 * cache()-memoized per request, mirroring resolveTenant. Roughly two dozen modules call this,
 * and each call was a cookie read, a Postgres query and a KMS Decrypt. A request-scoped memo
 * is discarded with the request, so unlike a TTL cache it cannot serve stale findings.
 */
export const resolveRequestContext = cache(async function resolveRequestContext(): Promise<AccountContext> {
  const tenant = await resolveTenant();
  const store = await cookies();
  const selectedId = store.get(SELECTED_ACCOUNT_COOKIE)?.value ?? null;
  const repo = makeAccountsRepo({ db: getDb(), crypto: kmsCrypto });
  return resolveContext(repo, tenant.tenantId, selectedId, tenant.scope);
});
