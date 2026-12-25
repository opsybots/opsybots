// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, beforeEach } from "vitest";
import { makeTestDb, stubCrypto } from "./test/db";
import { makeAccountsRepo, type AccountsRepo } from "./accounts-repo";
import { resolveContext } from "./request-context";
import { tenants, connectedAccounts } from "./schema";
import type { TenancyDb } from "./db";
import { scopeAllows, type ViewerScope } from "@/lib/auth/viewer-scope";
import type { Account } from "@/lib/multiaccount/registry";

const ALL: ViewerScope = { kind: "all" };

/**
 * A hand-rolled fake of the two methods `resolveContext` calls, honoring `ViewerScope` exactly
 * like the real repo's `scopeFilter` (accounts-repo.ts) does, so the SF-07 tests below exercise
 * the real contract rather than a stub that ignores it. `tenantId` is deliberately ignored: this
 * fake models one tenant's account list, not a multi-tenant datastore.
 */
function fakeRepo(accountIds: string[]): AccountsRepo {
  const accounts: Record<string, Account> = Object.fromEntries(
    accountIds.map((accountId) => [
      accountId,
      {
        accountId,
        label: accountId,
        roleArn: `arn:aws:iam::${accountId}:role/r`,
        externalId: "secret",
        region: "us-east-1",
        resourcePrefix: "opsybots",
      } satisfies Account,
    ]),
  );
  return {
    async getForTenant(_tenantId: string, accountId: string, scope: ViewerScope) {
      const account = accounts[accountId];
      if (!account) return null;
      return scopeAllows(scope, accountId) ? account : null;
    },
    async firstActiveForTenant(_tenantId: string, scope: ViewerScope) {
      const id = accountIds.find((accountId) => scopeAllows(scope, accountId));
      return id ? accounts[id]! : null;
    },
  } as unknown as AccountsRepo;
}

const input = {
  accountId: "111122223333",
  label: "Prod",
  roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
  externalId: "secret",
  region: "us-east-1",
  resourcePrefix: "opsybots",
};

describe("resolveContext", () => {
  let db: TenancyDb;
  let tenantId: string;
  beforeEach(async () => {
    db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    tenantId = t!.id;
  });

  it("returns the EMPTY context (not the ambient bucket) when the tenant has no accounts", async () => {
    const repo = makeAccountsRepo({ db, crypto: stubCrypto });
    const ctx = await resolveContext(repo, tenantId, null, ALL);
    expect(ctx.accountId).toBeNull();
    // Must serve an empty source, never the dashboard's own ambient findings bucket.
    expect(ctx.source).toBeDefined();
    expect(await ctx.source!.listAgentIds()).toEqual([]);
  });

  it("builds the selected account's context from the datastore", async () => {
    const repo = makeAccountsRepo({ db, crypto: stubCrypto });
    await repo.create(tenantId, input);
    const ctx = await resolveContext(repo, tenantId, "111122223333", ALL);
    expect(ctx.accountId).toBe("111122223333");
    expect(ctx.region).toBe("us-east-1");
    expect(ctx.bucket).toBe("opsybots-agent-findings"); // derived default
  });

  it("falls back to the empty context for an unknown/stale selection with no accounts", async () => {
    const repo = makeAccountsRepo({ db, crypto: stubCrypto });
    const ctx = await resolveContext(repo, tenantId, "999999999999", ALL);
    expect(ctx.accountId).toBeNull();
    expect(ctx.source).toBeDefined();
  });

  it("defaults to the sole active account when nothing is selected", async () => {
    const repo = makeAccountsRepo({ db, crypto: stubCrypto });
    await repo.create(tenantId, input);
    const ctx = await resolveContext(repo, tenantId, null, ALL);
    expect(ctx.accountId).toBe("111122223333");
    expect(ctx.bucket).toBe("opsybots-agent-findings");
  });

  it("defaults to an active account when the selection is stale but accounts exist", async () => {
    const repo = makeAccountsRepo({ db, crypto: stubCrypto });
    await repo.create(tenantId, input);
    const ctx = await resolveContext(repo, tenantId, "999999999999", ALL);
    expect(ctx.accountId).toBe("111122223333");
  });

  it("defaults to the oldest active account when several are connected", async () => {
    const repo = makeAccountsRepo({ db, crypto: stubCrypto });
    const cipher = await stubCrypto.encrypt("secret");
    await db.insert(connectedAccounts).values({
      tenantId,
      accountId: "111111111111",
      label: "Older",
      roleArn: "arn:aws:iam::111111111111:role/r",
      externalIdCipher: cipher,
      region: "us-east-1",
      resourcePrefix: "opsybots",
      status: "active",
      createdAt: new Date("2026-01-01T00:00:00Z"),
    });
    await db.insert(connectedAccounts).values({
      tenantId,
      accountId: "222222222222",
      label: "Newer",
      roleArn: "arn:aws:iam::222222222222:role/r",
      externalIdCipher: cipher,
      region: "us-west-2",
      resourcePrefix: "opsybots",
      status: "active",
      createdAt: new Date("2026-02-01T00:00:00Z"),
    });
    const ctx = await resolveContext(repo, tenantId, null, ALL);
    expect(ctx.accountId).toBe("111111111111"); // deterministic: oldest first
  });

  it("stays on the empty context when the only account is still pending (never defaults to non-active)", async () => {
    const repo = makeAccountsRepo({ db, crypto: stubCrypto });
    await repo.create(tenantId, { ...input, status: "pending" });
    const ctx = await resolveContext(repo, tenantId, null, ALL);
    expect(ctx.accountId).toBeNull();
    expect(ctx.source).toBeDefined();
  });
});

describe("resolveContext scope (SF-07)", () => {
  const SCOPED_TO_ONE: ViewerScope = { kind: "accounts", accountIds: ["111111111111"] };

  it("resolves a selected account that is in scope", async () => {
    const repo = fakeRepo(["111111111111", "222222222222"]);
    const ctx = await resolveContext(repo, "t1", "111111111111", SCOPED_TO_ONE);
    expect(ctx.accountId).toBe("111111111111");
  });

  // A stale or hand-edited cookie must behave exactly like one naming a removed account:
  // fall through to the fallback. It must NEVER resolve.
  it("falls through when the cookie names an out-of-scope account", async () => {
    const repo = fakeRepo(["111111111111", "222222222222"]);
    const ctx = await resolveContext(repo, "t1", "222222222222", SCOPED_TO_ONE);
    expect(ctx.accountId).toBe("111111111111");
  });

  // THE CROSS-TENANT INVARIANT. A scoped member with no accounts must land on the empty
  // context, the same place a tenant with no connections lands, and must NEVER fall through
  // to the dashboard's own ambient findings bucket.
  it("serves the empty context to a scoped member with no accounts", async () => {
    const repo = fakeRepo(["111111111111", "222222222222"]);
    const ctx = await resolveContext(repo, "t1", null, { kind: "accounts", accountIds: [] });
    expect(ctx.accountId).toBeNull();
    expect(ctx.bucket).toBe("none");
  });

  it("is unchanged for an unscoped member", async () => {
    const repo = fakeRepo(["111111111111", "222222222222"]);
    const ctx = await resolveContext(repo, "t1", null, ALL);
    expect(ctx.accountId).toBe("111111111111");
  });
});
