// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { makeTestDb } from "./test/db";
import { tenants } from "./schema";
import { makeReportDeliveriesRepo } from "./report-deliveries-repo";

async function seedTenant(db: Awaited<ReturnType<typeof makeTestDb>>) {
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  return t!.id;
}

describe("report-deliveries-repo", () => {
  it("records a delivery and reports it as delivered", async () => {
    const db = await makeTestDb();
    const repo = makeReportDeliveriesRepo({ db });
    const tid = await seedTenant(db);
    expect(await repo.hasDelivered(tid, "111122223333", "2026-06-15", "email")).toBe(false);
    await repo.recordDelivery(tid, "111122223333", "2026-06-15", "email", 3);
    expect(await repo.hasDelivered(tid, "111122223333", "2026-06-15", "email")).toBe(true);
  });
  it("is idempotent on the unique key (double record does not throw)", async () => {
    const db = await makeTestDb();
    const repo = makeReportDeliveriesRepo({ db });
    const tid = await seedTenant(db);
    await repo.recordDelivery(tid, "acct", "2026-06-15", "email", 1);
    await repo.recordDelivery(tid, "acct", "2026-06-15", "email", 1); // no throw
    expect(await repo.hasDelivered(tid, "acct", "2026-06-15", "email")).toBe(true);
  });
  it("hasAnyDelivery ignores the channel but still scopes to the week and account", async () => {
    // The prewarm asks "has this week's brief gone out at all", so delivery on EITHER channel
    // must answer yes: it is deciding whether to stop paying for regeneration, and a brief that
    // reached the customer by email has served its purpose whether or not Slack also got it.
    // The week and account scoping still has to hold, or one week's delivery would suppress
    // every later week's brief.
    const db = await makeTestDb();
    const repo = makeReportDeliveriesRepo({ db });
    const tid = await seedTenant(db);
    expect(await repo.hasAnyDelivery(tid, "acct", "2026-06-15")).toBe(false);
    await repo.recordDelivery(tid, "acct", "2026-06-15", "slack", 1);
    expect(await repo.hasAnyDelivery(tid, "acct", "2026-06-15")).toBe(true);
    expect(await repo.hasAnyDelivery(tid, "acct", "2026-06-22")).toBe(false);
    expect(await repo.hasAnyDelivery(tid, "other-acct", "2026-06-15")).toBe(false);
  });
  it("distinguishes weeks and channels", async () => {
    const db = await makeTestDb();
    const repo = makeReportDeliveriesRepo({ db });
    const tid = await seedTenant(db);
    await repo.recordDelivery(tid, "acct", "2026-06-15", "email", 1);
    expect(await repo.hasDelivered(tid, "acct", "2026-06-22", "email")).toBe(false);
    expect(await repo.hasDelivered(tid, "acct", "2026-06-15", "slack")).toBe(false);
  });
  it("lists a week's rows on every channel, for this tenant only", async () => {
    const db = await makeTestDb();
    const repo = makeReportDeliveriesRepo({ db });
    const tid = await seedTenant(db);
    const other = await seedTenant(db);
    await repo.recordDelivery(tid, "acct", "2026-06-15", "email", 1);
    await repo.recordDelivery(tid, "acct", "2026-06-15", "slack:one", 1);
    await repo.recordDelivery(tid, "acct-2", "2026-06-15", "slack", 1);
    await repo.recordDelivery(tid, "acct", "2026-06-08", "slack:old", 1);
    await repo.recordDelivery(other, "acct", "2026-06-15", "slack:theirs", 1);
    const rows = await repo.listForWeek(tid, "2026-06-15");
    expect(rows).toHaveLength(3);
    expect(rows).toEqual(
      expect.arrayContaining([
        { accountId: "acct", channel: "email" },
        { accountId: "acct", channel: "slack:one" },
        { accountId: "acct-2", channel: "slack" },
      ]),
    );
  });
});
