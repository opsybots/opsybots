// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  contextForAccount,
  __resetContextCache,
  __cacheKeysForTest,
  TTL_MS,
  MAX_ENTRIES,
} from "./context";
import type { Account } from "./registry";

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

describe("contextForAccount cache key", () => {
  beforeEach(() => __resetContextCache());

  it("reuses the context for an identical account", () => {
    expect(contextForAccount(acct())).toBe(contextForAccount(acct()));
  });

  // Each of these proves the key by CHANGING one field and asserting a miss. Asserting a
  // hit proves nothing about the key: a key of the empty string would pass that.
  it("misses when the ExternalId differs, which is how two tenants sharing one AWS account id stay separate", () => {
    expect(contextForAccount(acct())).not.toBe(contextForAccount(acct({ externalId: "ext-tenant-b" })));
  });

  it("misses when the role ARN differs", () => {
    expect(contextForAccount(acct())).not.toBe(
      contextForAccount(acct({ roleArn: "arn:aws:iam::111111111111:role/other" })),
    );
  });

  it("misses when the region differs", () => {
    expect(contextForAccount(acct())).not.toBe(contextForAccount(acct({ region: "us-west-2" })));
  });

  it("misses when the bucket differs", () => {
    expect(contextForAccount(acct())).not.toBe(contextForAccount(acct({ bucket: "custom-bucket" })));
  });

  it("misses when the resource prefix differs", () => {
    expect(contextForAccount(acct())).not.toBe(contextForAccount(acct({ resourcePrefix: "example" })));
  });

  it("misses when the label differs, so a rename shows at once", () => {
    contextForAccount(acct());
    expect(contextForAccount(acct({ label: "Acme Retail" })).label).toBe("Acme Retail");
  });

  // The S3 read cache is keyed on cacheScope, and a rename must not empty it.
  it("keeps the same cacheScope across a rename", () => {
    expect(contextForAccount(acct({ label: "Acme Retail" })).cacheScope).toBe(
      contextForAccount(acct()).cacheScope,
    );
  });

  it("does not put the ExternalId in the map key", () => {
    contextForAccount(acct());
    expect(__cacheKeysForTest().join("|")).not.toContain("ext-tenant-a");
  });
});

/**
 * The two bounds on the memo holding live AWS credential providers (#245). ttl-cache.test.ts
 * proves the generic rules; these prove THIS call site is subject to them. The TTL is what
 * eventually lets a re-onboarded account through even if some future key change stops
 * distinguishing it, so an unbounded entry here is a stuck-credentials bug, not just memory.
 */
describe("contextForAccount cache bounds", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-08-06T00:00:00Z"));
    __resetContextCache();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("stops serving a cached context once the TTL has elapsed", () => {
    const first = contextForAccount(acct());
    vi.advanceTimersByTime(TTL_MS + 1);
    expect(contextForAccount(acct())).not.toBe(first);
  });

  it("still serves it just inside the TTL", () => {
    const first = contextForAccount(acct());
    vi.advanceTimersByTime(TTL_MS - 1);
    expect(contextForAccount(acct())).toBe(first);
  });

  it("bounds the memo at MAX_ENTRIES, evicting the oldest account first", () => {
    const oldest = acct({ accountId: "000000000000" });
    const firstCtx = contextForAccount(oldest);
    for (let i = 1; i < MAX_ENTRIES; i++) {
      contextForAccount(acct({ accountId: String(i).padStart(12, "0") }));
    }

    // Exactly at the ceiling, nothing has been dropped yet.
    expect(__cacheKeysForTest()).toHaveLength(MAX_ENTRIES);
    expect(contextForAccount(oldest)).toBe(firstCtx);

    // One more distinct account holds the ceiling by dropping the oldest. Reading `oldest` on
    // the line above did NOT save it, which is the FIFO behavior both caches document.
    contextForAccount(acct({ accountId: "999999999999" }));
    expect(__cacheKeysForTest()).toHaveLength(MAX_ENTRIES);
    expect(contextForAccount(oldest)).not.toBe(firstCtx);
  });
});
