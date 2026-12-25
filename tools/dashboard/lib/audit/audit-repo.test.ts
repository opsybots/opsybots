// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { isNull } from "drizzle-orm";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { tenants, users, memberships, auditEvents } from "@/lib/tenancy/schema";
import { makeAuditRepo, AUDIT_DETAIL_MAX, AUDIT_TARGET_MAX } from "./audit-repo";
import { AUDIT_ACTIONS } from "./actions";

async function seed(db: Awaited<ReturnType<typeof makeTestDb>>) {
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const [u] = await db
    .insert(users)
    .values({ cognitoSub: "sub-1", email: "a@example.com" })
    .returning();
  return { tenantId: t!.id, userId: u!.id };
}

describe("audit-repo", () => {
  it("records an event and reads it back", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    const repo = makeAuditRepo({ db });

    await repo.record({
      tenantId,
      actorUserId: userId,
      actorEmail: "a@example.com",
      actorRole: "admin",
      action: AUDIT_ACTIONS.memberRemoved,
      outcome: "success",
      targetType: "membership",
      targetId: "m-1",
      targetLabel: "b@example.com",
      detail: { role: "editor" },
      sourceIp: "203.0.113.7",
    });

    const rows = await repo.listForTenantWithAuth(tenantId, { limit: 50 });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.action).toBe("member.removed");
    expect(rows[0]!.outcome).toBe("success");
    expect(rows[0]!.targetLabel).toBe("b@example.com");
    expect(rows[0]!.detail).toEqual({ role: "editor" });
    expect(rows[0]!.createdAt).toBeInstanceOf(Date);
  });

  it("never returns another tenant's rows", async () => {
    const db = await makeTestDb();
    const a = await seed(db);
    const [t2] = await db.insert(tenants).values({ name: "Other" }).returning();
    const repo = makeAuditRepo({ db });

    await repo.record({
      tenantId: a.tenantId,
      actorUserId: a.userId,
      actorEmail: "a@example.com",
      actorRole: "admin",
      action: AUDIT_ACTIONS.memberRemoved,
      outcome: "success",
      detail: {},
    });

    expect(await repo.listForTenantWithAuth(t2!.id, { limit: 50 })).toHaveLength(0);
  });

  // targetId and targetLabel take client-supplied values, and the gate writes a DENIAL row before
  // any call site has parsed them, so the lowest-privileged member can drive arbitrary text into
  // these columns just by being refused. They are unbounded `text` in an append-only table, so the
  // bound has to be enforced here, at the one chokepoint every writer passes through.
  it("truncates an over-long targetId and targetLabel rather than storing them whole", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    const repo = makeAuditRepo({ db });
    const huge = "x".repeat(AUDIT_TARGET_MAX * 40);

    await repo.record({
      tenantId,
      actorUserId: userId,
      actorEmail: "a@example.com",
      actorRole: "viewer",
      action: AUDIT_ACTIONS.accountDisconnected,
      outcome: "denied",
      targetType: "connected_account",
      targetId: huge,
      targetLabel: huge,
      detail: {},
    });

    const [row] = await repo.listForTenantWithAuth(tenantId, { limit: 10 });
    expect(row!.targetId).toHaveLength(AUDIT_TARGET_MAX);
    expect(row!.targetLabel).toHaveLength(AUDIT_TARGET_MAX);
    expect(row!.targetId).toBe("x".repeat(AUDIT_TARGET_MAX));
  });

  // `detail` is the fourth user-influenced column and was the only one with no write-time bound.
  // The reachable vector is addMember's failure path, which writes the attempted address into
  // `detail`, from an `AddMemberInput` that carries no `.max()`.
  it("caps a string value in detail the same way it caps targetLabel", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    const repo = makeAuditRepo({ db });
    const longEmail = `${"x".repeat(2000)}@example.com`;

    await repo.record({
      tenantId,
      actorUserId: userId,
      actorEmail: "a@example.com",
      actorRole: "admin",
      action: AUDIT_ACTIONS.memberAdded,
      outcome: "failed",
      detail: { reason: "login_failed", role: "viewer", email: longEmail },
    });

    const [row] = await repo.listForTenantWithAuth(tenantId, { limit: 10 });
    // Under AUDIT_DETAIL_MAX once the value is capped, so the row keeps its useful fields: the
    // whole-document bound alone would not have caught this.
    expect(row!.detail.reason).toBe("login_failed");
    expect(row!.detail.role).toBe("viewer");
    expect(row!.detail.email).toHaveLength(AUDIT_TARGET_MAX);
  });

  it("replaces a detail document that still serializes past the cap", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    const repo = makeAuditRepo({ db });
    // Per-value capping cannot bound this: every string is short, there are simply many of them.
    // Key count is not the bound either; serialized size is.
    const many: Record<string, unknown> = {};
    for (let i = 0; i < 2000; i += 1) many[`k${i}`] = "v";

    await repo.record({
      tenantId,
      actorUserId: userId,
      actorEmail: "a@example.com",
      actorRole: "viewer",
      action: AUDIT_ACTIONS.accountDisconnected,
      outcome: "denied",
      detail: many,
    });

    const [row] = await repo.listForTenantWithAuth(tenantId, { limit: 10 });
    expect(row!.detail).toEqual({
      audit_detail_truncated: true,
      audit_detail_length: expect.any(Number),
    });
    expect(JSON.stringify(row!.detail).length).toBeLessThanOrEqual(AUDIT_DETAIL_MAX);
  });

  it("bounds a single nested value that per-key capping cannot reach", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    const repo = makeAuditRepo({ db });

    await repo.record({
      tenantId,
      actorUserId: userId,
      actorEmail: "a@example.com",
      actorRole: "viewer",
      action: AUDIT_ACTIONS.agentRunTriggered,
      outcome: "denied",
      detail: { nested: { blob: "y".repeat(AUDIT_DETAIL_MAX * 2) } },
    });

    const [row] = await repo.listForTenantWithAuth(tenantId, { limit: 10 });
    expect(row!.detail.audit_detail_truncated).toBe(true);
    expect(JSON.stringify(row!.detail).length).toBeLessThanOrEqual(AUDIT_DETAIL_MAX);
  });

  // actorEmail is a REQUIRED (NOT NULL) text column, and unlike targetId/targetLabel it is not
  // even authenticated on the recordAuthEvent path: an anonymous POST to signInAction can carry
  // any string in its email field. Same bound, same reasoning, applied to a required string.
  it("truncates an over-long actorEmail on an unauthenticated (untenanted) write", async () => {
    const db = await makeTestDb();
    const repo = makeAuditRepo({ db });
    const huge = "y".repeat(AUDIT_TARGET_MAX * 40);

    await repo.record({
      tenantId: null,
      actorUserId: null,
      actorEmail: huge,
      actorRole: null,
      action: AUDIT_ACTIONS.loginFailed,
      outcome: "failed",
      detail: {},
      sourceIp: "198.51.100.4",
    });

    const [row] = await db.select().from(auditEvents).where(isNull(auditEvents.tenantId));
    expect(row!.actorEmail).toHaveLength(AUDIT_TARGET_MAX);
    expect(row!.actorEmail).toBe("y".repeat(AUDIT_TARGET_MAX));
  });

  // Truncation must not disturb the ordinary case: a uuid, an AWS account id, an agent id and an
  // email all sit far under the cap and have to come back byte for byte.
  it("leaves a normal-length target untouched", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    const repo = makeAuditRepo({ db });

    await repo.record({
      tenantId,
      actorUserId: userId,
      actorEmail: "a@example.com",
      actorRole: "admin",
      action: AUDIT_ACTIONS.accountDisconnected,
      outcome: "success",
      targetType: "connected_account",
      targetId: "111122223333",
      targetLabel: "Prod",
      detail: {},
    });

    const [row] = await repo.listForTenantWithAuth(tenantId, { limit: 10 });
    expect(row!.targetId).toBe("111122223333");
    expect(row!.targetLabel).toBe("Prod");
  });

  it("stores an auth event with no tenant and no user", async () => {
    const db = await makeTestDb();
    const repo = makeAuditRepo({ db });

    await repo.record({
      tenantId: null,
      actorUserId: null,
      actorEmail: "nobody@example.com",
      actorRole: null,
      action: AUDIT_ACTIONS.loginFailed,
      outcome: "failed",
      detail: {},
      sourceIp: "198.51.100.4",
    });

    const [row] = await db.select().from(auditEvents).where(isNull(auditEvents.tenantId));
    expect(row!.actorEmail).toBe("nobody@example.com");
    expect(row!.tenantId).toBeNull();
  });

  it("surfaces a member's auth events to their tenant, but not a stranger's", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    await db.insert(memberships).values({ tenantId, userId, role: "admin" });
    const repo = makeAuditRepo({ db });

    await repo.record({
      tenantId: null,
      actorUserId: userId,
      actorEmail: "a@example.com",
      actorRole: null,
      action: AUDIT_ACTIONS.loginFailed,
      outcome: "failed",
      detail: {},
    });
    await repo.record({
      tenantId: null,
      actorUserId: null,
      actorEmail: "stranger@example.com",
      actorRole: null,
      action: AUDIT_ACTIONS.loginFailed,
      outcome: "failed",
      detail: {},
    });

    const rows = await repo.listForTenantWithAuth(tenantId, { limit: 50 });
    expect(rows.map((r) => r.actorEmail)).toEqual(["a@example.com"]);
  });

  // Filtering must happen in SQL, before LIMIT is applied, or a filtered
  // view can never page (every raw page gets thinned in memory, so page.length < limit always and
  // nextCursor is permanently null). Interleaving 5 denied rows with 5 non-denied ones and paging
  // with limit=2 proves the filter runs at the query level: if it ran after LIMIT instead, the
  // first page would come back with fewer than 2 denied rows (or none), not exactly 2.
  it("applies the outcome filter in SQL, so a filtered view still pages a full page at a time", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    const repo = makeAuditRepo({ db });

    for (let i = 0; i < 5; i++) {
      await repo.record({
        tenantId,
        actorUserId: userId,
        actorEmail: "a@example.com",
        actorRole: "admin",
        action: AUDIT_ACTIONS.memberRemoved,
        outcome: "success",
        detail: {},
      });
      await repo.record({
        tenantId,
        actorUserId: userId,
        actorEmail: "a@example.com",
        actorRole: "viewer",
        action: AUDIT_ACTIONS.accountDisconnected,
        outcome: "denied",
        detail: {},
      });
    }

    const page1 = await repo.listForTenantWithAuth(tenantId, { limit: 2, outcome: "denied" });
    expect(page1).toHaveLength(2);
    expect(page1.every((r) => r.outcome === "denied")).toBe(true);

    const last1 = page1[page1.length - 1]!;
    const page2 = await repo.listForTenantWithAuth(tenantId, {
      limit: 2,
      outcome: "denied",
      before: { createdAt: last1.createdAt, id: last1.id },
    });
    expect(page2).toHaveLength(2);
    expect(page2.every((r) => r.outcome === "denied")).toBe(true);

    const last2 = page2[page2.length - 1]!;
    const page3 = await repo.listForTenantWithAuth(tenantId, {
      limit: 2,
      outcome: "denied",
      before: { createdAt: last2.createdAt, id: last2.id },
    });
    expect(page3).toHaveLength(1);
    expect(page3[0]!.outcome).toBe("denied");

    // No fourth denied row remains.
    const last3 = page3[0]!;
    const page4 = await repo.listForTenantWithAuth(tenantId, {
      limit: 2,
      outcome: "denied",
      before: { createdAt: last3.createdAt, id: last3.id },
    });
    expect(page4).toHaveLength(0);
  });

  // Category is a prefix rule on `action` (POSTURE_PREFIXES in activity-view.ts); this proves the
  // SQL predicate built from that same array classifies consistently with categoryOf.
  it("applies the category filter in SQL using the posture prefix rule", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    const repo = makeAuditRepo({ db });

    await repo.record({
      tenantId,
      actorUserId: userId,
      actorEmail: "a@example.com",
      actorRole: "admin",
      action: AUDIT_ACTIONS.memberRemoved, // access
      outcome: "success",
      detail: {},
    });
    await repo.record({
      tenantId,
      actorUserId: userId,
      actorEmail: "a@example.com",
      actorRole: "admin",
      action: AUDIT_ACTIONS.agentPaused, // posture
      outcome: "success",
      detail: {},
    });

    const posture = await repo.listForTenantWithAuth(tenantId, { limit: 50, category: "posture" });
    expect(posture.map((r) => r.action)).toEqual([AUDIT_ACTIONS.agentPaused]);

    const access = await repo.listForTenantWithAuth(tenantId, { limit: 50, category: "access" });
    expect(access.map((r) => r.action)).toEqual([AUDIT_ACTIONS.memberRemoved]);
  });

  it("applies the actorEmail filter in SQL", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    const repo = makeAuditRepo({ db });

    await repo.record({
      tenantId,
      actorUserId: userId,
      actorEmail: "a@example.com",
      actorRole: "admin",
      action: AUDIT_ACTIONS.memberRemoved,
      outcome: "success",
      detail: {},
    });
    await repo.record({
      tenantId,
      actorUserId: userId,
      actorEmail: "other@example.com",
      actorRole: "admin",
      action: AUDIT_ACTIONS.memberRoleChanged,
      outcome: "success",
      detail: {},
    });

    const rows = await repo.listForTenantWithAuth(tenantId, {
      limit: 50,
      actorEmail: "other@example.com",
    });
    expect(rows.map((r) => r.actorEmail)).toEqual(["other@example.com"]);
  });

  // The cursor must carry (createdAt, id), not createdAt alone, because the
  // query orders by (created_at desc, id desc). Two rows are inserted with an IDENTICAL createdAt
  // (a raw insert, since repo.record always takes the DB default) to force the tie; a bare
  // `createdAt < before` would skip the second one entirely once a page boundary landed exactly on
  // that timestamp, which is the wrong direction for an append-only audit log.
  it("does not skip a row sharing the previous page's exact timestamp", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    const repo = makeAuditRepo({ db });
    const same = new Date("2026-08-29T10:00:00.000Z");

    await db.insert(auditEvents).values([
      {
        tenantId,
        actorUserId: userId,
        actorEmail: "a@example.com",
        actorRole: "admin",
        action: AUDIT_ACTIONS.memberRemoved,
        outcome: "success",
        detail: {},
        createdAt: same,
      },
      {
        tenantId,
        actorUserId: userId,
        actorEmail: "a@example.com",
        actorRole: "admin",
        action: AUDIT_ACTIONS.memberRoleChanged,
        outcome: "success",
        detail: {},
        createdAt: same,
      },
    ]);

    const first = await repo.listForTenantWithAuth(tenantId, { limit: 1 });
    expect(first).toHaveLength(1);
    expect(first[0]!.createdAt).toEqual(same);

    const second = await repo.listForTenantWithAuth(tenantId, {
      limit: 1,
      before: { createdAt: first[0]!.createdAt, id: first[0]!.id },
    });
    expect(second).toHaveLength(1);
    expect(second[0]!.createdAt).toEqual(same);
    expect(second[0]!.id).not.toBe(first[0]!.id);

    const third = await repo.listForTenantWithAuth(tenantId, {
      limit: 1,
      before: { createdAt: second[0]!.createdAt, id: second[0]!.id },
    });
    expect(third).toHaveLength(0);
  });
});

// Customer-edition spec 4.9. The customer edition has one organization, so a sign-in attempt whose
// email matched no user would otherwise be visible to nobody.
describe("listForTenantWithAuth with includeUntenanted", () => {
  /** A tenant row, a member's untenanted sign-in, a stranger's untenanted sign-in, and a second
   *  tenant's row, each at its own instant so the expected order is exact. */
  async function seedMixed(db: Awaited<ReturnType<typeof makeTestDb>>) {
    const { tenantId, userId } = await seed(db);
    await db.insert(memberships).values({ tenantId, userId, role: "admin" });
    const [other] = await db.insert(tenants).values({ name: "Other" }).returning();
    await db.insert(auditEvents).values([
      {
        tenantId,
        actorUserId: userId,
        actorEmail: "a@example.com",
        actorRole: "admin",
        action: AUDIT_ACTIONS.memberRemoved,
        outcome: "success",
        detail: {},
        createdAt: new Date("2026-09-01T10:00:00.000Z"),
      },
      {
        tenantId: null,
        actorUserId: userId,
        actorEmail: "a@example.com",
        actorRole: null,
        action: AUDIT_ACTIONS.loginSucceeded,
        outcome: "success",
        detail: {},
        createdAt: new Date("2026-09-01T10:01:00.000Z"),
      },
      {
        tenantId: null,
        actorUserId: null,
        actorEmail: "stranger@example.com",
        actorRole: null,
        action: AUDIT_ACTIONS.loginFailed,
        outcome: "failed",
        detail: {},
        sourceIp: "198.51.100.4",
        createdAt: new Date("2026-09-01T10:02:00.000Z"),
      },
      {
        tenantId: other!.id,
        actorUserId: null,
        actorEmail: "x@other.example",
        actorRole: "admin",
        action: AUDIT_ACTIONS.memberRemoved,
        outcome: "success",
        detail: {},
        createdAt: new Date("2026-09-01T10:03:00.000Z"),
      },
    ]);
    return { tenantId };
  }

  it("adds every untenanted row, a stranger's included, and never another tenant's", async () => {
    const db = await makeTestDb();
    const { tenantId } = await seedMixed(db);
    const repo = makeAuditRepo({ db });

    const rows = await repo.listForTenantWithAuth(tenantId, { limit: 50, includeUntenanted: true });
    expect(rows.map((r) => r.action)).toEqual([
      AUDIT_ACTIONS.loginFailed,
      AUDIT_ACTIONS.loginSucceeded,
      AUDIT_ACTIONS.memberRemoved,
    ]);
    expect(rows[0]!.actorEmail).toBe("stranger@example.com");
    expect(rows.some((r) => r.actorEmail === "x@other.example")).toBe(false);
  });

  it("leaves untenanted rows out when unset or false", async () => {
    const db = await makeTestDb();
    const { tenantId } = await seedMixed(db);
    const repo = makeAuditRepo({ db });

    const unset = await repo.listForTenantWithAuth(tenantId, { limit: 50 });
    const off = await repo.listForTenantWithAuth(tenantId, { limit: 50, includeUntenanted: false });
    expect(unset.map((r) => r.action)).toEqual([AUDIT_ACTIONS.loginSucceeded, AUDIT_ACTIONS.memberRemoved]);
    expect(off.map((r) => r.id)).toEqual(unset.map((r) => r.id));
  });

  it("applies the filters to the widened set in SQL", async () => {
    const db = await makeTestDb();
    const { tenantId } = await seedMixed(db);
    const repo = makeAuditRepo({ db });

    const rows = await repo.listForTenantWithAuth(tenantId, {
      limit: 50,
      outcome: "failed",
      includeUntenanted: true,
    });
    expect(rows.map((r) => r.actorEmail)).toEqual(["stranger@example.com"]);
  });

  // The cursor is the (createdAt, id) tuple over the widened set. A tenant row and an untenanted
  // row share one exact instant, so a page boundary lands on the tie across the two kinds.
  it("pages tenant and untenanted rows on one cursor, skipping and repeating none", async () => {
    const db = await makeTestDb();
    const { tenantId, userId } = await seed(db);
    const repo = makeAuditRepo({ db });
    const at = (minute: number) => new Date(Date.UTC(2026, 8, 1, 10, minute));
    const common = { actorRole: null, outcome: "failed", detail: {} };

    const inserted = await db
      .insert(auditEvents)
      .values([
        { ...common, tenantId, actorUserId: userId, actorEmail: "a@example.com", action: AUDIT_ACTIONS.memberRemoved, createdAt: at(1) },
        { ...common, tenantId: null, actorUserId: null, actorEmail: "s1@example.com", action: AUDIT_ACTIONS.loginFailed, createdAt: at(2) },
        { ...common, tenantId, actorUserId: userId, actorEmail: "a@example.com", action: AUDIT_ACTIONS.memberRemoved, createdAt: at(3) },
        { ...common, tenantId: null, actorUserId: null, actorEmail: "s2@example.com", action: AUDIT_ACTIONS.loginFailed, createdAt: at(4) },
        { ...common, tenantId, actorUserId: userId, actorEmail: "a@example.com", action: AUDIT_ACTIONS.memberRemoved, createdAt: at(5) },
        { ...common, tenantId: null, actorUserId: null, actorEmail: "s3@example.com", action: AUDIT_ACTIONS.loginFailed, createdAt: at(5) },
      ])
      .returning({ id: auditEvents.id });

    const seen: string[] = [];
    let before: { createdAt: Date; id: string } | undefined;
    for (let guard = 0; guard < 10; guard++) {
      const page = await repo.listForTenantWithAuth(tenantId, { limit: 2, before, includeUntenanted: true });
      if (page.length === 0) break;
      seen.push(...page.map((r) => r.id));
      const last = page[page.length - 1]!;
      before = { createdAt: last.createdAt, id: last.id };
    }

    expect(seen).toHaveLength(6);
    expect(new Set(seen).size).toBe(6);
    expect(new Set(seen)).toEqual(new Set(inserted.map((r) => r.id)));
  });
});
