// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { AccountContext } from "./client";
import { getCallerIdentity, __resetCallerIdentityCache, TTL_MS, MAX_ENTRIES } from "./sts";

/**
 * #551 also asked to rule on this cache: it used to key on `ctx.accountId ?? "__ambient__"`,
 * the raw 12-digit AWS account number. `connected_accounts` is unique on (tenant_id,
 * account_id), so two tenants can connect the same AWS account and read it under different
 * assumed roles. The `account_id` field of a GetCallerIdentity result is the same in both cases
 * (it names the target account, not the caller), but `arn`/`user_id` name the ASSUMED ROLE
 * SESSION, which differs by resourcePrefix, and both feed user-visible output (the account
 * footer's identity line, `defaultAddedBy`'s suppression-attribution prefill). Keying on
 * accountId alone would hand one tenant's role identity to another's request. The fix mirrors
 * the S3 read cache (lib/aws/s3-cache.ts): key on `ctx.cacheScope`, the same identity tuple
 * `contextForAccount` already memoizes on, and do not cache a context with no `cacheScope` or
 * with a `source` (the empty context) at all.
 */

function fakeSts(id: { Account: string; Arn: string; UserId: string }) {
  return { send: vi.fn(async () => ({ Account: id.Account, Arn: id.Arn, UserId: id.UserId })) };
}

function ctxWith(over: Partial<AccountContext> & { sts?: ReturnType<typeof fakeSts> }): AccountContext {
  const { sts, ...rest } = over;
  return {
    accountId: "111111111111",
    label: "Acme",
    region: "us-east-1",
    resourcePrefix: "opsybots",
    bucket: "opsybots-agent-findings",
    clients: { sts: sts ?? fakeSts({ Account: "111111111111", Arn: "arn:x", UserId: "u" }) } as never,
    ...rest,
  };
}

describe("getCallerIdentity caching", () => {
  beforeEach(() => __resetCallerIdentityCache());

  it("reuses the cached identity for the same cacheScope", async () => {
    const sts = fakeSts({
      Account: "111111111111",
      Arn: "arn:aws:sts::111111111111:assumed-role/opsybots-dashboard-reader/s1",
      UserId: "AROA1",
    });
    const ctx = ctxWith({ cacheScope: "scope-a", sts });
    const first = await getCallerIdentity(ctx);
    const second = await getCallerIdentity(ctx);
    expect(second).toEqual(first);
    expect(sts.send).toHaveBeenCalledTimes(1);
  });

  it("misses across two tenants sharing one AWS account id but different cacheScope, so tenant B never sees tenant A's role identity", async () => {
    const stsA = fakeSts({
      Account: "111111111111",
      Arn: "arn:aws:sts::111111111111:assumed-role/tenant-a-dashboard-reader/s1",
      UserId: "AROA-A",
    });
    const stsB = fakeSts({
      Account: "111111111111",
      Arn: "arn:aws:sts::111111111111:assumed-role/tenant-b-dashboard-reader/s1",
      UserId: "AROA-B",
    });
    const ctxA = ctxWith({ cacheScope: "tenant-a|111111111111", sts: stsA });
    const ctxB = ctxWith({ cacheScope: "tenant-b|111111111111", sts: stsB });

    const idA = await getCallerIdentity(ctxA);
    const idB = await getCallerIdentity(ctxB);

    // account_id is genuinely the same (both read the same AWS account); arn must not be.
    expect(idA.account_id).toBe(idB.account_id);
    expect(idA.arn).not.toBe(idB.arn);
    expect(stsA.send).toHaveBeenCalledTimes(1);
    expect(stsB.send).toHaveBeenCalledTimes(1);
  });

  it("does not cache a context with no cacheScope: every call re-reads STS", async () => {
    const sts = fakeSts({ Account: "111111111111", Arn: "arn:x", UserId: "u" });
    const ctx = ctxWith({ cacheScope: undefined, sts });
    await getCallerIdentity(ctx);
    await getCallerIdentity(ctx);
    expect(sts.send).toHaveBeenCalledTimes(2);
  });

  it("bypasses the cache entirely for a source-backed (empty) context", async () => {
    const callerIdentity = vi.fn(async () => ({
      account_id: undefined,
      arn: undefined,
      user_id: undefined,
    }));
    const ctx = ctxWith({ cacheScope: "should-be-ignored", source: { callerIdentity } as never });
    await getCallerIdentity(ctx);
    await getCallerIdentity(ctx);
    expect(callerIdentity).toHaveBeenCalledTimes(2);
  });
});

describe("getCallerIdentity cache bounds", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-08-06T00:00:00Z"));
    __resetCallerIdentityCache();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("stops serving a cached identity once the TTL has elapsed", async () => {
    const sts = fakeSts({ Account: "1", Arn: "arn:x", UserId: "u" });
    const ctx = ctxWith({ cacheScope: "scope-ttl", sts });
    await getCallerIdentity(ctx);
    vi.advanceTimersByTime(TTL_MS + 1);
    await getCallerIdentity(ctx);
    expect(sts.send).toHaveBeenCalledTimes(2);
  });

  it("still serves it just inside the TTL", async () => {
    const sts = fakeSts({ Account: "1", Arn: "arn:x", UserId: "u" });
    const ctx = ctxWith({ cacheScope: "scope-ttl", sts });
    await getCallerIdentity(ctx);
    vi.advanceTimersByTime(TTL_MS - 1);
    await getCallerIdentity(ctx);
    expect(sts.send).toHaveBeenCalledTimes(1);
  });

  it("bounds the memo at MAX_ENTRIES, evicting the oldest scope first", async () => {
    const oldestSts = fakeSts({ Account: "1", Arn: "arn:oldest", UserId: "u" });
    const oldestCtx = ctxWith({ cacheScope: "scope-000", sts: oldestSts });
    await getCallerIdentity(oldestCtx);

    for (let i = 1; i < MAX_ENTRIES; i++) {
      await getCallerIdentity(
        ctxWith({ cacheScope: `scope-${String(i).padStart(3, "0")}`, sts: fakeSts({ Account: "1", Arn: "arn:x", UserId: "u" }) }),
      );
    }

    // Exactly at the ceiling: the oldest entry is still cached.
    await getCallerIdentity(oldestCtx);
    expect(oldestSts.send).toHaveBeenCalledTimes(1);

    // One more distinct scope evicts the oldest.
    await getCallerIdentity(ctxWith({ cacheScope: "scope-999", sts: fakeSts({ Account: "1", Arn: "arn:x", UserId: "u" }) }));
    await getCallerIdentity(oldestCtx);
    expect(oldestSts.send).toHaveBeenCalledTimes(2);
  });
});
