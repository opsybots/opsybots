// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { fromTemporaryCredentials } from "@aws-sdk/credential-providers";
import { GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import { createTtlCache } from "@/lib/cache/ttl-cache";
import { clientsFor, type AccountContext } from "@/lib/aws/client";
import { bucketFor, connectionKey } from "@/lib/multiaccount/context";
import type { Account } from "@/lib/multiaccount/registry";

/** The manager role ARN, derived by convention (same account, sibling of `${prefix}-dashboard-reader`). */
export function managerRoleArn(account: Pick<Account, "accountId" | "resourcePrefix">): string {
  return `arn:aws:iam::${account.accountId}:role/${account.resourcePrefix}-dashboard-manager`;
}

/**
 * Keyed on the full connection identity via `connectionKey()` (`lib/multiaccount/context.ts`),
 * the SAME helper the reader memo uses, with the MANAGER role ARN passed in place of the
 * reader's `roleArn`. One shared helper rather than two near-identical copies is deliberate: two
 * copies is how this cache's key drifted from the reader's in the first place (#551) and how it
 * could drift again if a future field were added to only one of them.
 *
 * `connected_accounts` is unique on `(tenant_id, account_id)`, not on `account_id` alone, so two
 * workspaces can connect the SAME AWS account. Keying on accountId alone let the first workspace
 * to populate this cache hand the second workspace's Run Now / schedule edits its own manager
 * role, ExternalId, region, prefix and bucket, i.e. one tenant writing to another tenant's install
 * (#551).
 *
 * TTL mirrors the reader context's own choice, and for the same reason: the manager role is
 * assumed with DurationSeconds=3600 (1 hour), and `fromTemporaryCredentials` auto-refreshes the
 * actual STS credentials on its own before they expire, so this TTL is not what keeps the
 * credentials fresh. It bounds how long the memoized AccountContext (and the live credential
 * provider it holds) can live in the process at all, at the same fraction of the credential
 * lifetime the reader uses (15 min = 1/4 of 3600s), so the write-side memo ages out on the same
 * cadence as the read-side one rather than quietly outliving it. MAX_ENTRIES mirrors the reader's
 * bound too: this cache draws from the same (tenant, account) universe the reader memo does, just
 * through a narrower set of call sites (run-now, schedule edits, reconcile, the footprint probe),
 * so the same ceiling is a safe upper bound here as well.
 *
 * Exported so a test derives the bounds from here rather than restating them, matching the reader
 * memo and the KMS decrypt memo.
 */
export const TTL_MS = 15 * 60 * 1000;
export const MAX_ENTRIES = 200;
const cache = createTtlCache<AccountContext>({ ttlMs: TTL_MS, max: MAX_ENTRIES });

/** Test seams. Not used by product code. */
export function __resetManagerContextCache(): void {
  cache.clear();
}
export function __managerCacheKeysForTest(): string[] {
  return cache.keys();
}

/** AccountContext whose clients assume the WRITE-scoped manager role. Memoized on the full
 *  connection identity (see the module comment above), never on accountId alone.
 *  Use ONLY for run-now / schedule mutations — reads keep using the reader context. */
export function managerContextForAccount(account: Account): AccountContext {
  const key = connectionKey(account, managerRoleArn(account));
  const hit = cache.get(key);
  if (hit !== undefined) return hit;
  const credentials = fromTemporaryCredentials({
    params: {
      RoleArn: managerRoleArn(account),
      RoleSessionName: "opsybots-dashboard-mgr",
      ExternalId: account.externalId,
      DurationSeconds: 3600,
    },
  });
  const ctx: AccountContext = {
    accountId: account.accountId,
    label: account.label,
    region: account.region,
    resourcePrefix: account.resourcePrefix,
    bucket: bucketFor(account),
    clients: clientsFor({ region: account.region, credentials }),
  };
  cache.set(key, ctx);
  return ctx;
}

/** True if the manager role exists + is assumable (account migrated to the v0.5.0+ template).
 *  False ⇒ disable run-now/schedule controls and prompt a stack update. */
export async function managerAvailable(account: Account): Promise<boolean> {
  try {
    const ctx = managerContextForAccount(account);
    await ctx.clients.sts.send(new GetCallerIdentityCommand({}));
    return true;
  } catch {
    return false;
  }
}
