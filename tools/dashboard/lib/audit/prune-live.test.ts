// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { tenants, users, auditEvents } from "@/lib/tenancy/schema";
import { getDb, getPurgeDb } from "@/lib/tenancy/db";
import { liveAuditPruneDeps, makeAuditPruneDeps } from "./prune-live";
import { pruneAuditEvents } from "./prune";
import { AUDIT_ACTIONS } from "./actions";
import { WRITE_BATCH } from "@/lib/tenancy/dsql-limits";

// Spread the real module and replace only the two accessors, so every other export stays real
// (a bare vi.mock factory drops every export it does not name). getDb throws: the prune must
// never reach the app database, whose role holds no DELETE on audit_events in production.
vi.mock("@/lib/tenancy/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/tenancy/db")>()),
  getDb: vi.fn(() => {
    throw new Error("the audit prune must not use the app database");
  }),
  getPurgeDb: vi.fn(),
}));

describe("audit prune (live)", () => {
  it("deletes only rows past the cutoff", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [u] = await db
      .insert(users)
      .values({ cognitoSub: "s", email: "a@example.com" })
      .returning();

    const base = {
      tenantId: t!.id,
      actorUserId: u!.id,
      actorEmail: "a@example.com",
      actorRole: "admin",
      action: AUDIT_ACTIONS.memberRemoved,
      outcome: "success",
      detail: {},
    };
    await db.insert(auditEvents).values([
      { ...base, createdAt: new Date("2020-01-01T00:00:00.000Z") },
      { ...base, createdAt: new Date("2026-08-01T00:00:00.000Z") },
    ]);

    const out = await pruneAuditEvents(
      makeAuditPruneDeps(new Date("2026-08-29T00:00:00.000Z"), db),
    );

    expect(out.pruned).toBe(1);
    const left = await db.select().from(auditEvents);
    expect(left).toHaveLength(1);
    expect(left[0]!.createdAt.getUTCFullYear()).toBe(2026);
  });

  async function seedEvents(
    db: Awaited<ReturnType<typeof makeTestDb>>,
    expired: number,
    recent: number,
  ): Promise<void> {
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const base = {
      tenantId: t!.id,
      actorEmail: "a@example.com",
      action: AUDIT_ACTIONS.memberRemoved,
      outcome: "success",
      detail: {},
    };
    const rows = [
      ...Array.from({ length: expired }, () => ({ ...base, createdAt: new Date("2020-01-01T00:00:00.000Z") })),
      ...Array.from({ length: recent }, () => ({ ...base, createdAt: new Date("2026-08-01T00:00:00.000Z") })),
    ];
    await db.insert(auditEvents).values(rows);
  }

  it("deletes every expired row across several batches, each one autocommit statement within the batch size", async () => {
    const db = await makeTestDb();
    await seedEvents(db, 5, 1);
    const deps = makeAuditPruneDeps(new Date("2026-08-29T00:00:00.000Z"), db, { batch: 2, cap: 100 });

    // Each batch is exactly one db.delete(...) statement. Counting them is what proves the batching
    // loop ran instead of one delete capped at 100: a single-delete implementation would still
    // return 5 and leave 1 row, passing the assertions below on their own. No batch opens a
    // transaction, because a single statement is already atomic.
    const del = vi.spyOn(db, "delete");
    const transaction = vi.spyOn(db, "transaction");
    expect(await deps.deleteEventsBefore(new Date("2026-01-01T00:00:00.000Z"))).toBe(5);
    // batch 2, cap 100, 5 expired: batch of 2, batch of 2, batch of 1 (short) -> 3 batches.
    expect(del).toHaveBeenCalledTimes(3);
    expect(transaction).not.toHaveBeenCalled();
    del.mockRestore();
    transaction.mockRestore();

    expect(await db.select().from(auditEvents)).toHaveLength(1);
  });

  it("stops at the cap even when more expired rows remain", async () => {
    const db = await makeTestDb();
    await seedEvents(db, 5, 1);
    const deps = makeAuditPruneDeps(new Date("2026-08-29T00:00:00.000Z"), db, { batch: 2, cap: 3 });

    const del = vi.spyOn(db, "delete");
    expect(await deps.deleteEventsBefore(new Date("2026-01-01T00:00:00.000Z"))).toBe(3);
    // batch 2, cap 3, 5 expired: batch of 2, then batch of 1 (capped) -> 2 batches.
    expect(del).toHaveBeenCalledTimes(2);
    del.mockRestore();

    expect(await db.select().from(auditEvents)).toHaveLength(3); // 2 expired + 1 recent
  });

  it("deletes more than one default WRITE_BATCH with the default limits", async () => {
    const db = await makeTestDb();
    await seedEvents(db, WRITE_BATCH + 1, 0);
    const deps = makeAuditPruneDeps(new Date("2026-08-29T00:00:00.000Z"), db);

    expect(await deps.deleteEventsBefore(new Date("2026-01-01T00:00:00.000Z"))).toBe(WRITE_BATCH + 1);
    expect(await db.select().from(auditEvents)).toHaveLength(0);
  });

  it("runs the live prune on the purge database, never the app database", async () => {
    const db = await makeTestDb();
    await seedEvents(db, 1, 1);
    vi.mocked(getPurgeDb).mockReturnValue(db);

    const out = await pruneAuditEvents(liveAuditPruneDeps(new Date("2026-08-29T00:00:00.000Z")));

    expect(out.pruned).toBe(1);
    expect(getPurgeDb).toHaveBeenCalled();
    expect(getDb).not.toHaveBeenCalled();
    expect(await db.select().from(auditEvents)).toHaveLength(1);
  });
});
