// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { createHash } from "node:crypto";
import { fromTemporaryCredentials } from "@aws-sdk/credential-providers";
import { createTtlCache } from "@/lib/cache/ttl-cache";
import { clientsFor, type AccountContext } from "@/lib/aws/client";
import type { Account } from "./registry";

/**
 * Keyed on the full identity tuple, not on accountId alone. Two reasons, both live:
 *
 * 1. Re-onboarding an account is delete-then-recreate, not an in-place edit: accounts-repo.ts's
 *    `.update(connectedAccounts)` calls only ever touch `label`, `enabledAgents`, or `status`, so
 *    region/bucket/resourcePrefix/ExternalId never change on an existing row. A reconnect instead
 *    removes the old row and calls `create` fresh (see accounts/connect/actions.ts), which mints
 *    a NEW ExternalId (and can carry different region/bucket/resourcePrefix values too). An
 *    accountId-only key would keep resolving to the old cached AccountContext, whose AssumeRole
 *    call carries the stale ExternalId, so it fails against the recreated role's trust policy
 *    until the cache entry happens to expire.
 * 2. The uniqueness constraint is (tenant_id, account_id), so two tenants can connect the
 *    same AWS account id. Including the ExternalId, which is minted per (tenant, account),
 *    makes the key tenant-unique.
 *
 * The ExternalId is hashed into the key rather than used raw, so a secret is not retained as
 * a map key. The credential provider stays cached: fromTemporaryCredentials auto-refreshes,
 * and that behavior is worth keeping. The bug was the key, not the caching.
 *
 * Exported so a test derives the bounds from here rather than keeping its own copy: a test that
 * hard-codes fifteen minutes still passes if this is changed to one.
 */
export const TTL_MS = 15 * 60 * 1000;
export const MAX_ENTRIES = 200;
const cache = createTtlCache<AccountContext>({ ttlMs: TTL_MS, max: MAX_ENTRIES });

/** Test seams. Not used by product code. */
export function __resetContextCache(): void {
  cache.clear();
}
export function __cacheKeysForTest(): string[] {
  return cache.keys();
}

/** Exported so `lib/fleet/manager-context.ts`'s manager-role memo, which needs the same default,
 *  does not keep its own copy (#551 review: two copies is how the manager memo's key drifted
 *  from this one in the first place). */
export function bucketFor(a: Account): string {
  return a.bucket ?? `${a.resourcePrefix}-agent-findings`;
}

/**
 * The shared identity-tuple key for every per-connection AccountContext memo: this module's own
 * reader memo below, and `lib/fleet/manager-context.ts`'s manager-role memo. One helper rather
 * than two near-identical copies is what keeps a future field added to the tuple from silently
 * missing one of the two memos (#551 review).
 *
 * `roleArn` is a parameter, not read off `Account`, because the two memos assume DIFFERENT roles
 * for the same connection: the reader passes `account.roleArn` (the stored
 * `<prefix>-dashboard-reader` role), the manager passes the derived `managerRoleArn(account)`
 * (`<prefix>-dashboard-manager`). Everything else in the tuple, accountId, region,
 * resourcePrefix, bucket, and the hashed ExternalId, is identical for both, since both are scoped
 * to the same `connected_accounts` row.
 */
export function connectionKey(a: Account, roleArn: string): string {
  const secret = createHash("sha256").update(a.externalId).digest("base64");
  return [a.accountId, roleArn, a.region, a.resourcePrefix, bucketFor(a), secret].join("|");
}

/** Build an AccountContext that reads `account` via an assumed read-only role. */
export function contextForAccount(account: Account): AccountContext {
  const identity = connectionKey(account, account.roleArn);
  // The context carries the label that pages show, so a rename has to miss this memo. cacheScope
  // below stays the identity alone, so a rename does not empty the S3 read cache.
  const key = `${identity}|${account.label}`;
  const hit = cache.get(key);
  if (hit !== undefined) return hit;

  // fromTemporaryCredentials assumes the role using the dashboard's own
  // credentials and auto-refreshes the temporary credentials before they expire.
  const credentials = fromTemporaryCredentials({
    params: {
      RoleArn: account.roleArn,
      RoleSessionName: "opsybots-dashboard",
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
    // The S3 read cache is keyed on the connection identity: the reading role, the hashed
    // ExternalId and the bucket. That is exactly what keeps two tenants connected to the same
    // AWS account from sharing cached reads. See AccountContext.cacheScope.
    cacheScope: identity,
  };

  cache.set(key, ctx);
  return ctx;
}
