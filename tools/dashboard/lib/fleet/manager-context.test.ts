// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  managerRoleArn,
  managerContextForAccount,
  __resetManagerContextCache,
  __managerCacheKeysForTest,
  TTL_MS,
  MAX_ENTRIES,
} from "./manager-context";
import type { Account } from "@/lib/multiaccount/registry";

describe("managerRoleArn", () => {
  it("derives the manager role ARN from account id + prefix (sibling of the reader role)", () => {
    expect(managerRoleArn({ accountId: "111122223333", resourcePrefix: "opsybots" })).toBe(
      "arn:aws:iam::111122223333:role/opsybots-dashboard-manager",
    );
    expect(managerRoleArn({ accountId: "999988887777", resourcePrefix: "examplepfx" })).toBe(
      "arn:aws:iam::999988887777:role/examplepfx-dashboard-manager",
    );
  });
});

function acct(over: Partial<Account> = {}): Account {
  return {
    accountId: "111111111111",
    label: "Acme",
    roleArn: "arn:aws:iam::111111111111:role/opsybots-dashboard-reader",
    externalId: "ext-tenant-a",
    region: "us-east-1",
    resourcePrefix: "opsybots",
    ...over,
  };
}

/**
 * Reproduces #551: two workspaces (tenants) can connect the SAME AWS account id, and the
 * manager-role cache used to key on accountId alone, so the second workspace's Run Now / schedule
 * edits assumed the FIRST workspace's manager role, ExternalId, region, prefix and bucket. Each
 * of these proves the key by CHANGING one field and asserting a miss, mirroring
 * lib/multiaccount/context.test.ts: asserting a hit proves nothing about the key.
 */
describe("managerContextForAccount cache key", () => {
  beforeEach(() => __resetManagerContextCache());

  it("reuses the context for an identical account", () => {
    expect(managerContextForAccount(acct())).toBe(managerContextForAccount(acct()));
  });

  it("misses when the ExternalId differs, which is how two tenants sharing one AWS account id stay separate", () => {
    expect(managerContextForAccount(acct())).not.toBe(
      managerContextForAccount(acct({ externalId: "ext-tenant-b" })),
    );
  });

  it("misses when the resource prefix differs (the manager role ARN is derived from it)", () => {
    expect(managerContextForAccount(acct())).not.toBe(
      managerContextForAccount(acct({ resourcePrefix: "example" })),
    );
  });

  it("misses when the region differs", () => {
    expect(managerContextForAccount(acct())).not.toBe(
      managerContextForAccount(acct({ region: "us-west-2" })),
    );
  });

  it("misses when the bucket differs", () => {
    expect(managerContextForAccount(acct())).not.toBe(
      managerContextForAccount(acct({ bucket: "custom-bucket" })),
    );
  });

  it("does not put the ExternalId in the map key", () => {
    managerContextForAccount(acct());
    expect(__managerCacheKeysForTest().join("|")).not.toContain("ext-tenant-a");
  });
});

/**
 * The two bounds on the memo holding live AWS credential providers for the WRITE-scoped manager
 * role (#551, mirroring #245's ttl-cache adoption on the reader memo). ttl-cache.test.ts proves
 * the generic rules; these prove THIS call site is subject to them.
 */
describe("managerContextForAccount cache bounds", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-08-06T00:00:00Z"));
    __resetManagerContextCache();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("stops serving a cached context once the TTL has elapsed", () => {
    const first = managerContextForAccount(acct());
    vi.advanceTimersByTime(TTL_MS + 1);
    expect(managerContextForAccount(acct())).not.toBe(first);
  });

  it("still serves it just inside the TTL", () => {
    const first = managerContextForAccount(acct());
    vi.advanceTimersByTime(TTL_MS - 1);
    expect(managerContextForAccount(acct())).toBe(first);
  });

  it("bounds the memo at MAX_ENTRIES, evicting the oldest account first", () => {
    const oldest = acct({ accountId: "000000000000" });
    const firstCtx = managerContextForAccount(oldest);
    for (let i = 1; i < MAX_ENTRIES; i++) {
      managerContextForAccount(acct({ accountId: String(i).padStart(12, "0") }));
    }

    // Exactly at the ceiling, nothing has been dropped yet.
    expect(__managerCacheKeysForTest()).toHaveLength(MAX_ENTRIES);
    expect(managerContextForAccount(oldest)).toBe(firstCtx);

    // One more distinct account holds the ceiling by dropping the oldest. Reading `oldest` on
    // the line above did NOT save it, which is the FIFO behavior both caches document.
    managerContextForAccount(acct({ accountId: "999999999999" }));
    expect(__managerCacheKeysForTest()).toHaveLength(MAX_ENTRIES);
    expect(managerContextForAccount(oldest)).not.toBe(firstCtx);
  });
});
