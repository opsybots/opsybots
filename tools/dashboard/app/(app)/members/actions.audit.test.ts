// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { tenants, users, memberships, auditEvents } from "@/lib/tenancy/schema";
import { withTx } from "@/lib/tenancy/db";
import { makeAuditRepo } from "@/lib/audit/audit-repo";
import { makeMembershipsRepo } from "@/lib/tenancy/memberships-repo";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";

// removeMember's mutation and its audit row share one transaction, which is the property that
// stops the log from disagreeing with the data. These exercise that pairing directly against a
// real database rather than through the server action, which needs a session to resolve.
describe("member removal audit", () => {
  it("commits the removal and its audit row together", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [u] = await db
      .insert(users)
      .values({ cognitoSub: "s", email: "b@example.com" })
      .returning();
    const [m] = await db
      .insert(memberships)
      .values({ tenantId: t!.id, userId: u!.id, role: "editor" })
      .returning();

    await withTx(async (tx) => {
      await makeMembershipsRepo({ db: tx }).remove(m!.id);
      await makeAuditRepo({ db: tx }).record({
        tenantId: t!.id,
        actorUserId: u!.id,
        actorEmail: "admin@example.com",
        actorRole: "admin",
        action: AUDIT_ACTIONS.memberRemoved,
        outcome: "success",
        targetType: "membership",
        targetId: m!.id,
        targetLabel: "b@example.com",
        detail: { removedRole: "editor" },
      });
    }, db);

    expect(await db.select().from(memberships)).toHaveLength(0);
    const events = await db.select().from(auditEvents);
    expect(events).toHaveLength(1);
    // The label survives the row it described.
    expect(events[0]!.targetLabel).toBe("b@example.com");
  });

  it("leaves no audit row when the removal fails", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();

    await expect(
      withTx(async (tx) => {
        await makeAuditRepo({ db: tx }).record({
          tenantId: t!.id,
          actorUserId: null,
          actorEmail: "admin@example.com",
          actorRole: "admin",
          action: AUDIT_ACTIONS.memberRemoved,
          outcome: "success",
          detail: {},
        });
        throw new Error("removal blew up");
      }, db),
    ).rejects.toThrow("removal blew up");

    expect(await db.select().from(auditEvents)).toHaveLength(0);
  });

  // getById is what freezes the label above, so it has to actually return the email. A projection
  // that dropped it would leave targetLabel pointing at a membership id that no longer resolves.
  it("getById returns the member's email for the frozen label", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [u] = await db
      .insert(users)
      .values({ cognitoSub: "s2", email: "c@example.com" })
      .returning();
    const [m] = await db
      .insert(memberships)
      .values({ tenantId: t!.id, userId: u!.id, role: "admin" })
      .returning();

    const row = await makeMembershipsRepo({ db }).getById(m!.id);
    expect(row).toMatchObject({ tenantId: t!.id, role: "admin", email: "c@example.com" });
  });
});
