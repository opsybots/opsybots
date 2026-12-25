// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { eq } from "drizzle-orm";
import { makeTestDb } from "@/lib/tenancy/test/db";
import {
  tenants,
  users,
  memberships,
  connectedAccounts,
  membershipAccountScopes,
} from "@/lib/tenancy/schema";
import { Forbidden } from "@/lib/auth/errors";
import type { TenancyDb } from "@/lib/tenancy/db";
import type { CognitoAdmin } from "./cognito-admin";
import { provisionMember, LoginCreateError } from "./provision-member";

function fakeCognito(login: { sub: string; created: boolean }) {
  const createLogin = vi.fn(async (_email: string) => login);
  const cognito: CognitoAdmin = {
    createLogin,
    resendLogin: vi.fn(async () => {}),
    endSignIns: vi.fn(async () => {}),
    replacePassword: vi.fn(async () => {}),
    deleteLogin: vi.fn(async () => ({ deleted: true })),
    pendingEmails: vi.fn(async () => new Set<string>()),
  };
  return { cognito, createLogin };
}

async function tenant(db: TenancyDb, name = "Acme"): Promise<string> {
  const [t] = await db.insert(tenants).values({ name }).returning();
  return t!.id;
}

async function account(db: TenancyDb, tenantId: string, accountId: string): Promise<string> {
  const [a] = await db
    .insert(connectedAccounts)
    .values({
      tenantId,
      accountId,
      label: accountId,
      roleArn: `arn:aws:iam::${accountId}:role/r`,
      externalIdCipher: Buffer.from("x"),
      region: "us-east-1",
      resourcePrefix: "opsybots",
    })
    .returning();
  return a!.id;
}

async function grantsOf(db: TenancyDb, membershipId: string): Promise<string[]> {
  const rows = await db
    .select({ id: membershipAccountScopes.connectedAccountId })
    .from(membershipAccountScopes)
    .where(eq(membershipAccountScopes.membershipId, membershipId));
  return rows.map((r) => r.id);
}

describe("provisionMember", () => {
  it("creates the login, the users row and the membership for a new person", async () => {
    const db = await makeTestDb();
    const tenantId = await tenant(db);
    const { cognito, createLogin } = fakeCognito({ sub: "sub-1", created: true });

    const r = await provisionMember(
      { db, cognito },
      { tenantId, email: "  New@Example.COM ", role: "editor", name: "New Person" },
    );

    expect(createLogin).toHaveBeenCalledWith("new@example.com");
    expect(r).toMatchObject({ loginCreated: true, membershipCreated: true, previousRole: null });
    const [u] = await db.select().from(users);
    expect(u).toMatchObject({ id: r.userId, email: "new@example.com", cognitoSub: "sub-1", name: "New Person" });
    const [m] = await db.select().from(memberships);
    expect(m).toMatchObject({ id: r.membershipId, userId: r.userId, tenantId, role: "editor", scoped: false });
  });

  it("reports a login that already existed as not created", async () => {
    const db = await makeTestDb();
    const tenantId = await tenant(db);
    const { cognito } = fakeCognito({ sub: "sub-1", created: false });

    const r = await provisionMember({ db, cognito }, { tenantId, email: "known@example.com", role: "viewer" });

    expect(r).toMatchObject({ loginCreated: false, membershipCreated: true });
  });

  // Remove keeps the users row, and a re-added person gets a new Cognito login with a new sub. The
  // row is found by email and pointed at the new sub, so their history stays on one row.
  it("reuses the users row of a person who was removed, rewriting its sub and keeping its name", async () => {
    const db = await makeTestDb();
    const tenantId = await tenant(db);
    const [old] = await db
      .insert(users)
      .values({ cognitoSub: "old-sub", email: "back@example.com", name: "Kept" })
      .returning();
    const { cognito } = fakeCognito({ sub: "new-sub", created: true });

    const r = await provisionMember({ db, cognito }, { tenantId, email: "back@example.com", role: "viewer" });

    expect(r.userId).toBe(old!.id);
    expect(r.membershipCreated).toBe(true);
    const rows = await db.select().from(users);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ id: old!.id, cognitoSub: "new-sub", name: "Kept" });
  });

  it("updates an existing membership and reports its previous role", async () => {
    const db = await makeTestDb();
    const tenantId = await tenant(db);
    const [u] = await db.insert(users).values({ cognitoSub: "sub-1", email: "bob@example.com" }).returning();
    const [m] = await db.insert(memberships).values({ userId: u!.id, tenantId, role: "viewer" }).returning();
    const { cognito } = fakeCognito({ sub: "sub-1", created: false });

    const r = await provisionMember({ db, cognito }, { tenantId, email: "bob@example.com", role: "editor" });

    expect(r).toMatchObject({ membershipId: m!.id, membershipCreated: false, previousRole: "viewer" });
    const rows = await db.select().from(memberships);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.role).toBe("editor");
  });

  // D2: whatever this makes an admin carries no scope, in the same transaction as the role write.
  it("clears the scope and its grants when it promotes a scoped viewer to admin", async () => {
    const db = await makeTestDb();
    const tenantId = await tenant(db);
    const a111 = await account(db, tenantId, "111111111111");
    const [u] = await db.insert(users).values({ cognitoSub: "sub-1", email: "bob@example.com" }).returning();
    const [m] = await db
      .insert(memberships)
      .values({ userId: u!.id, tenantId, role: "viewer", scoped: true })
      .returning();
    await db.insert(membershipAccountScopes).values({ membershipId: m!.id, connectedAccountId: a111 });
    const { cognito } = fakeCognito({ sub: "sub-1", created: false });

    const r = await provisionMember({ db, cognito }, { tenantId, email: "bob@example.com", role: "admin" });

    expect(r.previousRole).toBe("viewer");
    const [after] = await db.select().from(memberships);
    expect(after).toMatchObject({ role: "admin", scoped: false });
    expect(await grantsOf(db, m!.id)).toEqual([]);
  });

  // Refused before Cognito, so a refused request leaves no login and no email behind.
  it("refuses a scoped admin before creating any login", async () => {
    const db = await makeTestDb();
    const tenantId = await tenant(db);
    const { cognito, createLogin } = fakeCognito({ sub: "sub-1", created: true });

    await expect(
      provisionMember(
        { db, cognito },
        { tenantId, email: "boss@example.com", role: "admin", scopeAccountIds: ["111111111111"] },
      ),
    ).rejects.toBeInstanceOf(Forbidden);
    expect(createLogin).not.toHaveBeenCalled();
    expect(await db.select().from(users)).toHaveLength(0);
  });

  // scopeAccountIds: [] is not null, so it means "scoped, to nothing" (the documented meaning,
  // same as setMemberScope), not "unscoped". Distinct from omitting the field entirely, which
  // provisionMember treats as unscoped (see the "creates the login..." test above).
  it("scopes a member to zero accounts when scopeAccountIds is an empty array", async () => {
    const db = await makeTestDb();
    const tenantId = await tenant(db);
    const { cognito } = fakeCognito({ sub: "sub-1", created: true });

    const r = await provisionMember(
      { db, cognito },
      { tenantId, email: "carol@example.com", role: "viewer", scopeAccountIds: [] },
    );

    const [m] = await db.select().from(memberships).where(eq(memberships.id, r.membershipId));
    expect(m!.scoped).toBe(true);
    expect(await grantsOf(db, r.membershipId)).toEqual([]);
  });

  // The tenant filter is the security half of scoping: an id another tenant owns is dropped, never
  // granted.
  it("grants a scoped editor exactly the listed accounts this tenant owns", async () => {
    const db = await makeTestDb();
    const tenantId = await tenant(db, "Acme");
    const otherTenantId = await tenant(db, "Other");
    const a111 = await account(db, tenantId, "111111111111");
    await account(db, tenantId, "222222222222");
    await account(db, otherTenantId, "333333333333");
    const { cognito } = fakeCognito({ sub: "sub-1", created: true });

    const r = await provisionMember(
      { db, cognito },
      { tenantId, email: "carol@example.com", role: "editor", scopeAccountIds: ["111111111111", "333333333333"] },
    );

    const [m] = await db.select().from(memberships).where(eq(memberships.id, r.membershipId));
    expect(m!.scoped).toBe(true);
    expect(await grantsOf(db, r.membershipId)).toEqual([a111]);
  });

  // The membership ends up exactly as the input says: an Add without a scope is an admin saying
  // "every account", so the old grants go.
  it("widens a scoped member added again without a scope, dropping their grants", async () => {
    const db = await makeTestDb();
    const tenantId = await tenant(db);
    const a111 = await account(db, tenantId, "111111111111");
    const [u] = await db.insert(users).values({ cognitoSub: "sub-1", email: "carol@example.com" }).returning();
    const [m] = await db
      .insert(memberships)
      .values({ userId: u!.id, tenantId, role: "editor", scoped: true })
      .returning();
    await db.insert(membershipAccountScopes).values({ membershipId: m!.id, connectedAccountId: a111 });
    const { cognito } = fakeCognito({ sub: "sub-1", created: false });

    await provisionMember({ db, cognito }, { tenantId, email: "carol@example.com", role: "editor" });

    const [after] = await db.select().from(memberships);
    expect(after!.scoped).toBe(false);
    expect(await grantsOf(db, m!.id)).toEqual([]);
  });

  it("runs onWritten inside the transaction, so a throw from it rolls the membership back", async () => {
    const db = await makeTestDb();
    const tenantId = await tenant(db);
    const { cognito } = fakeCognito({ sub: "sub-1", created: true });
    const seen: number[] = [];

    await expect(
      provisionMember(
        {
          db,
          cognito,
          onWritten: async (tx, result) => {
            // Visible through tx, so it runs after the write and inside the same transaction.
            seen.push((await tx.select().from(memberships).where(eq(memberships.id, result.membershipId))).length);
            throw new Error("audit write failed");
          },
        },
        { tenantId, email: "new@example.com", role: "viewer" },
      ),
    ).rejects.toThrow("audit write failed");

    expect(seen).toEqual([1]);
    expect(await db.select().from(memberships)).toHaveLength(0);
    expect(await db.select().from(users)).toHaveLength(0);
  });

  it("wraps a Cognito failure in LoginCreateError and writes nothing", async () => {
    const db = await makeTestDb();
    const tenantId = await tenant(db);
    const { cognito, createLogin } = fakeCognito({ sub: "sub-1", created: true });
    const cause = Object.assign(new Error("slow down"), { name: "TooManyRequestsException" });
    createLogin.mockRejectedValueOnce(cause);

    const err = await provisionMember({ db, cognito }, { tenantId, email: "new@example.com", role: "viewer" }).then(
      () => null,
      (e: unknown) => e,
    );

    expect(err).toBeInstanceOf(LoginCreateError);
    expect((err as LoginCreateError).cause).toBe(cause);
    expect(await db.select().from(users)).toHaveLength(0);
    expect(await db.select().from(memberships)).toHaveLength(0);
  });
});
