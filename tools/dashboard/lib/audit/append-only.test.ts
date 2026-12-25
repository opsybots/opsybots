// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { eq } from "drizzle-orm";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { tenants, users, auditEvents } from "@/lib/tenancy/schema";
import { makeAuditRepo } from "./audit-repo";
import { AUDIT_ACTIONS } from "./actions";

async function seedOneEvent(db: Awaited<ReturnType<typeof makeTestDb>>) {
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const [u] = await db
    .insert(users)
    .values({ cognitoSub: "sub-1", email: "a@example.com" })
    .returning();
  await makeAuditRepo({ db }).record({
    tenantId: t!.id,
    actorUserId: u!.id,
    actorEmail: "a@example.com",
    actorRole: "admin",
    action: AUDIT_ACTIONS.memberRemoved,
    outcome: "success",
    detail: {},
  });
  return { tenantId: t!.id, userId: u!.id };
}

// drizzle-orm wraps every driver-level failure in a DrizzleQueryError whose own .message is a
// generic "Failed query: ..." string; the SQLSTATE and constraint name survive on the ES2022
// Error.cause chain instead (DrizzleQueryError always sets `cause` to the underlying pg error, see
// drizzle-orm/errors.ts). rejects.toThrow() only inspects .message, so asserting on the cause is
// what actually distinguishes this rejection from any other DB error.
//
// PGlite 0.5.8 is PostgreSQL 18, which reports a RESTRICT violation as 23001 (restrict_violation).
// Aurora DSQL reports 23503 for the same refusal, as the Phase 1 probe recorded (P4); the DSQL
// integration suite (lib/tenancy/dsql.integration.ts) asserts that code on a real cluster. The
// constraint name is what pins the rejection to this foreign key.
function rejectsWithRestrict() {
  return {
    cause: expect.objectContaining({
      code: "23001",
      constraint: "audit_events_tenant_id_tenants_id_fk",
    }),
  };
}

/**
 * audit_events is append-only through PRIVILEGES (serverless Phase 1): the app role holds no
 * UPDATE or DELETE on it, and only the purge role deletes, which only the retention prune uses.
 * PGlite runs this suite as the database owner, so privileges are invisible here; the DSQL
 * integration job (lib/tenancy/dsql.integration.ts) proves them on a real cluster.
 *
 * What PGlite CAN prove is the other half. The foreign key from tenants is RESTRICT, because a
 * cascaded delete is not checked against the deleting role's privileges and would remove audit
 * rows the app role cannot delete itself (probe P4).
 */
describe("audit_events and tenant deletion", () => {
  it("refuses a tenant delete while audit rows remain, and allows it once they are removed first", async () => {
    const db = await makeTestDb();
    const { tenantId } = await seedOneEvent(db);

    await expect(db.delete(tenants).where(eq(tenants.id, tenantId))).rejects.toMatchObject(
      rejectsWithRestrict(),
    );
    expect(await db.select().from(auditEvents)).toHaveLength(1);

    // The order the purge path follows: the purge role removes the audit rows, then the tenant goes.
    await db.delete(auditEvents).where(eq(auditEvents.tenantId, tenantId));
    await db.delete(tenants).where(eq(tenants.id, tenantId));
    expect(await db.select().from(tenants)).toHaveLength(0);
  });

  it("keeps an audit row when its actor is deleted, with only the actor link cleared", async () => {
    const db = await makeTestDb();
    const { userId } = await seedOneEvent(db);

    await db.delete(users).where(eq(users.id, userId));

    const rows = await db.select().from(auditEvents);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.actorUserId).toBeNull();
    expect(rows[0]!.actorEmail).toBe("a@example.com");
  });
});
