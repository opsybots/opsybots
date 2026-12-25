// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { eq } from "drizzle-orm";
import { makeTestDb } from "./test/db";
import { resolveTenant, resolveTenantWith } from "./current-tenant";
import {
  tenants,
  users,
  memberships,
  connectedAccounts,
  membershipAccountScopes,
} from "./schema";
import type { TenancyDb } from "./db";
import { NoAccessError } from "@/lib/auth/errors";
import type { Role } from "@/lib/auth/roles";

// resolveTenant, the request-scoped entry point, reads a session and the live database. Both are
// stubbed so the cookie test can run it for real against the test database.
const { getSession, live, cookies } = vi.hoisted(() => ({
  getSession: vi.fn(),
  live: { db: null as unknown },
  cookies: vi.fn(),
}));
vi.mock("@/lib/auth/session", () => ({ getSession }));
vi.mock("next/headers", () => ({ cookies }));
vi.mock("./db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./db")>()),
  getDb: () => live.db as TenancyDb,
}));

beforeEach(() => {
  getSession.mockReset();
  cookies.mockReset();
});

async function seedUser(db: Awaited<ReturnType<typeof makeTestDb>>, sub: string) {
  const [u] = await db.insert(users).values({ cognitoSub: sub, email: `${sub}@x.com` }).returning();
  return u!;
}

/**
 * A single tenant + membership, optionally scoped to a set of freshly-connected accounts
 * (SF-07). Mirrors the fixture shape in scopes-repo.test.ts. `grantAccountIds` is a list of
 * 12-digit account ids to connect and grant; pass `[]` to seed a scoped member with nothing
 * granted (the empty-allowlist case).
 */
async function seedMember(
  db: Awaited<ReturnType<typeof makeTestDb>>,
  opts: { role: Role; scoped: boolean; grantAccountIds?: string[] },
) {
  const sub = `sub-${Math.random().toString(36).slice(2)}`;
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const [u] = await db.insert(users).values({ cognitoSub: sub, email: `${sub}@x.com` }).returning();
  const [m] = await db
    .insert(memberships)
    .values({ userId: u!.id, tenantId: t!.id, role: opts.role, scoped: opts.scoped })
    .returning();

  for (const accountId of opts.grantAccountIds ?? []) {
    const [acct] = await db
      .insert(connectedAccounts)
      .values({
        tenantId: t!.id,
        accountId,
        label: accountId,
        roleArn: `arn:aws:iam::${accountId}:role/r`,
        externalIdCipher: Buffer.from("x"),
        region: "us-east-1",
        resourcePrefix: "opsybots",
      })
      .returning();
    await db
      .insert(membershipAccountScopes)
      .values({ membershipId: m!.id, connectedAccountId: acct!.id });
  }

  return { sub, tenantId: t!.id, membershipId: m!.id };
}

describe("resolveTenantWith", () => {
  it("a user with one membership resolves to it", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const u = await seedUser(db, "sub-1");
    await db.insert(memberships).values({ userId: u.id, tenantId: t!.id, role: "editor" });

    expect(await resolveTenantWith(db, "sub-1")).toMatchObject({
      tenantId: t!.id,
      name: "Acme",
      userId: u.id,
      email: "sub-1@x.com",
      role: "editor",
    });
  });

  it("carries no workspace list, status or demo window: the install has one organization", async () => {
    const db = await makeTestDb();
    const { sub } = await seedMember(db, { role: "admin", scoped: false });
    const ctx = await resolveTenantWith(db, sub);
    expect(Object.keys(ctx).sort()).toEqual(
      ["email", "name", "role", "scope", "tenantId", "userId"],
    );
  });

  it("throws NoAccessError when the user is unknown", async () => {
    const db = await makeTestDb();
    await expect(resolveTenantWith(db, "ghost")).rejects.toBeInstanceOf(NoAccessError);
  });

  it("a user with no membership is refused", async () => {
    const db = await makeTestDb();
    await seedUser(db, "sub-4");
    await expect(resolveTenantWith(db, "sub-4")).rejects.toBeInstanceOf(NoAccessError);
  });
});

// Every other test seeds exactly one membership, so none of them can tell a query filtered by the
// caller from one that is not. This one seeds a second user with a NEWER membership in another tenant
// and a higher role: an unfiltered query ordered newest first would resolve the caller to that tenant
// and that role, which is a privilege escalation across tenants.
describe("resolveTenantWith: the caller's own membership", () => {
  it("resolves to the caller's tenant, role and grants, never another user's newer membership", async () => {
    const db = await makeTestDb();
    const a = await seedMember(db, { role: "viewer", scoped: true, grantAccountIds: ["111111111111"] });
    const b = await seedMember(db, { role: "admin", scoped: true, grantAccountIds: ["222222222222"] });
    await db
      .update(memberships)
      .set({ createdAt: new Date("2020-01-01T00:00:00Z") })
      .where(eq(memberships.id, a.membershipId));
    await db
      .update(memberships)
      .set({ createdAt: new Date("2026-01-01T00:00:00Z") })
      .where(eq(memberships.id, b.membershipId));

    const ctxA = await resolveTenantWith(db, a.sub);

    expect(ctxA.tenantId).toBe(a.tenantId);
    expect(ctxA.tenantId).not.toBe(b.tenantId);
    expect(ctxA.role).toBe("viewer");
    expect(ctxA.scope).toEqual({ kind: "accounts", accountIds: ["111111111111"] });

    // And the other direction, so the test cannot pass by always answering with the oldest.
    const ctxB = await resolveTenantWith(db, b.sub);
    expect(ctxB.tenantId).toBe(b.tenantId);
    expect(ctxB.role).toBe("admin");
    expect(ctxB.scope).toEqual({ kind: "accounts", accountIds: ["222222222222"] });
  });
});

describe("resolveTenant", () => {
  it("the selected-tenant cookie is not read", async () => {
    const db = await makeTestDb();
    live.db = db;
    const { sub, tenantId } = await seedMember(db, { role: "viewer", scoped: false });
    const [other] = await db.insert(tenants).values({ name: "Other" }).returning();
    getSession.mockResolvedValue({ sub, email: `${sub}@x.com` });
    // Even a store that offers another tenant's id is never consulted.
    cookies.mockResolvedValue({ get: vi.fn(() => ({ value: other!.id })) });

    const ctx = await resolveTenant();

    expect(ctx.tenantId).toBe(tenantId);
    expect(cookies).not.toHaveBeenCalled();
  });

  it("refuses a request with no session", async () => {
    getSession.mockResolvedValue(null);
    await expect(resolveTenant()).rejects.toBeInstanceOf(NoAccessError);
  });
});

describe("resolveTenantWith scope (SF-07)", () => {
  it("gives an unscoped member the all-accounts scope", async () => {
    const db = await makeTestDb();
    const { sub } = await seedMember(db, { role: "editor", scoped: false });
    const ctx = await resolveTenantWith(db, sub);
    expect(ctx.scope).toEqual({ kind: "all" });
  });

  it("gives a scoped member exactly their granted account ids", async () => {
    const db = await makeTestDb();
    const { sub } = await seedMember(db, {
      role: "editor",
      scoped: true,
      grantAccountIds: ["111111111111"],
    });
    const ctx = await resolveTenantWith(db, sub);
    expect(ctx.scope).toEqual({ kind: "accounts", accountIds: ["111111111111"] });
  });

  // Reachable by disconnecting the member's last account. It must mean "no accounts",
  // never "all accounts"; see spec D3.
  it("gives a scoped member with no grants an EMPTY allowlist, not all-accounts", async () => {
    const db = await makeTestDb();
    const { sub } = await seedMember(db, { role: "editor", scoped: true, grantAccountIds: [] });
    const ctx = await resolveTenantWith(db, sub);
    expect(ctx.scope).toEqual({ kind: "accounts", accountIds: [] });
  });
});
