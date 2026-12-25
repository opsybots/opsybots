// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import { createTtlCache } from "@/lib/cache/ttl-cache";
import { ambientContext, type AccountContext } from "./client";

export interface CallerIdentity {
  account_id: string | undefined;
  arn: string | undefined;
  user_id: string | undefined;
}

/**
 * Keyed on `ctx.cacheScope`, the same identity tuple `lib/multiaccount/context.ts` memoizes the
 * reader AccountContext on, never on `ctx.accountId` alone (#551). `connected_accounts` is
 * unique on (tenant_id, account_id), so two tenants can connect the SAME AWS account and read it
 * under different assumed roles. The `account_id` field of a GetCallerIdentity result is the
 * same either way (it names the target account, not the caller), but `arn` and `user_id` name
 * the ASSUMED ROLE SESSION: the role in that ARN is whichever `roleArn` the connection stored
 * (conventionally `<resourcePrefix>-dashboard-reader`, though nothing here derives one from the
 * other), and `ctx.cacheScope` already keys on both that `roleArn` and the hashed ExternalId, so
 * two tenants on the same AWS account land in separate entries. Both `arn` and `user_id` feed
 * user-visible output: the account-footer identity line (`app/(app)/layout.tsx`) and
 * `defaultAddedBy`'s suppression-attribution prefill. Keying on accountId alone would hand one
 * tenant's role identity to another tenant's request.
 *
 * Mirrors the S3 read cache's own rule (`lib/aws/s3-cache.ts`): a context with no `cacheScope`,
 * or with a `source` (the empty context, handled before the cache is even consulted), is NOT cached,
 * fail-closed, rather than falling back to a guessed key.
 *
 * TTL and max match the reader context memo this key is drawn from, so the two age out on the
 * same cadence.
 *
 * Exported so a test derives the bounds from here rather than restating them.
 */
export const TTL_MS = 15 * 60 * 1000;
export const MAX_ENTRIES = 200;
const cache = createTtlCache<CallerIdentity>({ ttlMs: TTL_MS, max: MAX_ENTRIES });

/** Test seam. Not used by product code. */
export function __resetCallerIdentityCache(): void {
  cache.clear();
}

export async function getCallerIdentity(
  ctx: AccountContext = ambientContext(),
): Promise<CallerIdentity> {
  if (ctx.source) return ctx.source.callerIdentity();
  const key = ctx.cacheScope;
  if (key !== undefined) {
    const hit = cache.get(key);
    if (hit) return hit;
  }
  try {
    const out = await ctx.clients.sts.send(new GetCallerIdentityCommand({}));
    const id: CallerIdentity = {
      account_id: out.Account,
      arn: out.Arn,
      user_id: out.UserId,
    };
    // Reached only on success, and only cached when the caller has declared a scope, for the
    // same reason as above: an unscoped context has not said whose identity this is.
    if (key !== undefined) cache.set(key, id);
    return id;
  } catch {
    return { account_id: undefined, arn: undefined, user_id: undefined };
  }
}
