// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { createTtlCache } from "@/lib/cache/ttl-cache";
import { listAgentIds, listRunKeys, fetchRunHeaders, type RunKeyMeta } from "./s3";
import type { AccountContext } from "./client";
import type { RunHeader } from "@/lib/schema/findings";

/**
 * A process-scoped cache between the dashboard and S3 (#184).
 *
 * Every authed navigation re-listed each agent's prefix and re-read, re-parsed and re-validated
 * the same run documents, because nothing sat between the read path and S3. The fix belongs here
 * rather than at each call site: `lib/agent-runs.ts` is already the single loader every run read
 * goes through, so wrapping the reads it makes covers the whole read path by construction.
 *
 * WHAT IS CACHED, AND WHY ONLY THIS:
 *
 * - **Run headers**, keyed per S3 key. A run object is written exactly once under a ULID that is
 *   never reused, so the value at a given key cannot change and a hit can never be stale. This is
 *   the expensive one: it is a GET plus a full-body JSON.parse plus a Zod validation, and the
 *   header tier discards findings[] immediately afterwards, so the parsed result is small.
 * - **Run key listings** and **agent ids**, which are cheap per call but happen 9+ times per
 *   navigation and grow with history. Short TTL, since unlike a run body these DO change: a new
 *   run appears under a new key.
 * - **NOT full run bodies.** A findings-heavy account can carry thousands of findings per run, so
 *   caching parsed AgentRun objects would trade a bounded, visible S3 cost for an unbounded,
 *   invisible heap cost in a function with a fixed memory size. #243 removes most of the
 *   full-tier reads instead, which is the better lever.
 * - **NOT Lambda or EventBridge describes.** Those back controls that are written and then
 *   immediately re-read (pause/resume a schedule, reconfigure, run-now), where serving a value
 *   from before the write is a UI-honesty bug. Findings data has no such write path.
 *
 * WHY NOT WIRED INTO lib/aws/s3.ts DIRECTLY: run-now polls `listRunKeys` waiting for a brand-new
 * run to appear. Caching that call by default would make the poll blind for the length of the
 * TTL, reporting a completed run as still running. Callers opt in by importing from here; the
 * ones that need to observe a change keep importing the uncached functions.
 */

/** A run body never changes at a given key, so this bounds memory, not staleness. */
export const RUN_HEADER_TTL_MS = 15 * 60 * 1000;
export const RUN_HEADER_MAX = 2000;

/** New runs appear under new keys, so these must turn over faster than runs arrive. */
export const LISTING_TTL_MS = 60 * 1000;
export const LISTING_MAX = 500;

const headerCache = createTtlCache<RunHeader>({
  ttlMs: RUN_HEADER_TTL_MS,
  max: RUN_HEADER_MAX,
});
const listingCache = createTtlCache<unknown>({ ttlMs: LISTING_TTL_MS, max: LISTING_MAX });

/** Test seam. Not used by product code. */
export function __resetS3Cache(): void {
  headerCache.clear();
  listingCache.clear();
}

/**
 * The cache key prefix for this context, or null to bypass the cache entirely.
 *
 * Fail-closed on both counts. A context with a `source` (the empty context for a tenant with
 * no connected accounts) never touches S3, so there is nothing to cache and every
 * reason not to risk keying one. A context with no `cacheScope` has not declared whose
 * credentials it reads with, and the bucket name alone is not a safe stand-in: two tenants can
 * connect the same AWS account and resolve to the same bucket under different assumed roles.
 */
function scopeOf(ctx: AccountContext): string | null {
  if (ctx.source) return null;
  return ctx.cacheScope ?? null;
}

async function memo<T>(scope: string, key: string, load: () => Promise<T>): Promise<T> {
  const full = `${scope}|${key}`;
  const hit = listingCache.get(full);
  if (hit !== undefined) return hit as T;
  const value = await load();
  // Only on success: a throttle or an AwsAccessError must not become a sticky empty listing.
  listingCache.set(full, value);
  return value;
}

export async function cachedListAgentIds(ctx: AccountContext): Promise<string[]> {
  const scope = scopeOf(ctx);
  if (!scope) return listAgentIds(ctx);
  return memo(scope, "agent-ids", () => listAgentIds(ctx));
}

export async function cachedListRunKeys(
  agent_id: string,
  limit: number,
  ctx: AccountContext,
  opts: { window?: boolean } = {},
): Promise<RunKeyMeta[]> {
  const scope = scopeOf(ctx);
  if (!scope) return listRunKeys(agent_id, limit, ctx, opts);
  // limit and window are part of the key: the same agent read at limit 15 and at limit 200
  // yields different lists, and a windowed read can legitimately be a subset of a full one.
  const key = `run-keys|${agent_id}|${limit}|${opts.window ? "w" : "f"}`;
  return memo(scope, key, () => listRunKeys(agent_id, limit, ctx, opts));
}

/**
 * Header-tier read with a per-KEY cache, so a batch that overlaps a previous one pays only for
 * the keys it has not seen. Caching per batch instead would miss on every navigation, since
 * fetchCovering slices its batches by the deployed region count and a single new run shifts the
 * whole window.
 */
export async function cachedFetchRunHeaders(
  keys: string[],
  ctx: AccountContext,
): Promise<RunHeader[]> {
  const scope = scopeOf(ctx);
  if (!scope) return fetchRunHeaders(keys, ctx);

  const out: (RunHeader | undefined)[] = new Array(keys.length);
  const missing: string[] = [];
  const missingAt: number[] = [];
  keys.forEach((key, i) => {
    const hit = headerCache.get(`${scope}|${key}`);
    if (hit !== undefined) out[i] = hit;
    else {
      missing.push(key);
      missingAt.push(i);
    }
  });

  if (missing.length > 0) {
    const fetched = await fetchRunHeaders(missing, ctx);
    // fetchRunHeaders preserves input order and either resolves one header per key or throws,
    // so this zips exactly. The guard is for the case where that ever stops being true: a
    // mismatch means the positional pairing is unsafe, and mis-keying one tenant's run header
    // under another key is far worse than skipping the cache for this batch.
    if (fetched.length === missing.length) {
      fetched.forEach((header, j) => {
        const at = missingAt[j];
        const key = missing[j];
        if (at === undefined || key === undefined) return;
        out[at] = header;
        headerCache.set(`${scope}|${key}`, header);
      });
    } else {
      return fetchRunHeaders(keys, ctx);
    }
  }

  return out.filter((r): r is RunHeader => r !== undefined);
}
