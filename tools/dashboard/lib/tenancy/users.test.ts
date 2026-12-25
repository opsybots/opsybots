// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { eq } from "drizzle-orm";
import { makeTestDb } from "./test/db";
import { tenants, users, memberships } from "./schema";

describe("users + memberships schema", () => {
  it("stores a user and a membership with a role", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [u] = await db
      .insert(users)
      .values({ cognitoSub: "sub-1", email: "a@x.com", name: "A" })
      .returning();
    await db.insert(memberships).values({ userId: u!.id, tenantId: t!.id, role: "admin" });

    const rows = await db.select().from(memberships).where(eq(memberships.userId, u!.id));
    expect(rows).toHaveLength(1);
    expect(rows[0]!.role).toBe("admin");
  });

  it("rejects a duplicate (user, tenant) membership", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [u] = await db.insert(users).values({ cognitoSub: "sub-2", email: "b@x.com" }).returning();
    await db.insert(memberships).values({ userId: u!.id, tenantId: t!.id, role: "viewer" });
    await expect(
      db.insert(memberships).values({ userId: u!.id, tenantId: t!.id, role: "editor" }),
    ).rejects.toThrow();
  });

  it("rejects a duplicate email", async () => {
    const db = await makeTestDb();
    await db.insert(users).values({ cognitoSub: "s1", email: "dup@x.com" });
    await expect(db.insert(users).values({ cognitoSub: "s2", email: "dup@x.com" })).rejects.toThrow();
  });

  it("rejects a duplicate cognito_sub (the identity key)", async () => {
    const db = await makeTestDb();
    await db.insert(users).values({ cognitoSub: "dup-sub", email: "one@x.com" });
    await expect(
      db.insert(users).values({ cognitoSub: "dup-sub", email: "two@x.com" }),
    ).rejects.toThrow();
  });
});
