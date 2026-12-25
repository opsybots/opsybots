// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { AccountContext } from "@/lib/aws/client";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { makeAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { getDb } from "@/lib/tenancy/db";
import { kmsCrypto } from "@/lib/tenancy/crypto";
import { managerAvailable } from "@/lib/fleet/manager-context";
import { canRunNow } from "@/lib/agent-landing";

/** Resolve whether the current viewer may Run-now for the selected account. Fail-closed. */
export async function resolveRunNowGate(
  ctx: AccountContext,
): Promise<{ accountId: string | null; enabled: boolean }> {
  const accountId = ctx.accountId;
  if (!accountId) return { accountId: null, enabled: false }; // empty
  try {
    const { tenantId, role, scope } = await resolveTenant();
    const repo = makeAccountsRepo({ db: getDb(), crypto: kmsCrypto });
    const account = await repo.getForTenant(tenantId, accountId, scope);
    const mgr = account ? await managerAvailable(account) : false;
    return { accountId, enabled: canRunNow(accountId, role, mgr) };
  } catch {
    return { accountId, enabled: false };
  }
}
