// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, beforeEach } from "vitest";
import { makeTestDb } from "./test/db";
import { makeSchedulesRepo, type SchedulesRepo } from "./schedules-repo";
import { tenants } from "./schema";
import type { TenancyDb } from "./db";

async function seedTenant(db: TenancyDb): Promise<string> {
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  return t!.id;
}

describe("schedules repo", () => {
  let db: TenancyDb;
  let repo: SchedulesRepo;
  let tenantId: string;
  beforeEach(async () => {
    db = await makeTestDb();
    repo = makeSchedulesRepo({ db });
    tenantId = await seedTenant(db);
  });

  it("upserts desired state idempotently (insert then update on the same rule)", async () => {
    await repo.upsert(tenantId, "111122223333", "cost-watchdog", "opsybots-cost-watchdog-weekly", {
      scheduleExpression: "cron(0 13 ? * MON *)",
      enabled: true,
    });
    await repo.upsert(tenantId, "111122223333", "cost-watchdog", "opsybots-cost-watchdog-weekly", {
      scheduleExpression: "cron(0 13 ? * * *)",
      enabled: false,
    });
    const rows = await repo.listForAccount(tenantId, "111122223333");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.scheduleExpression).toBe("cron(0 13 ? * * *)");
    expect(rows[0]!.enabled).toBe(false);
  });

  it("listForAccount returns [] for an account with no desired rows", async () => {
    expect(await repo.listForAccount(tenantId, "999988887777")).toEqual([]);
  });

  it("deleteForAccount removes only that account's rows", async () => {
    await repo.upsert(tenantId, "111122223333", "iam-auditor", "opsybots-iam-auditor-weekly", {
      scheduleExpression: "cron(0 13 ? * MON *)",
      enabled: true,
    });
    await repo.upsert(tenantId, "444455556666", "iam-auditor", "opsybots-iam-auditor-weekly", {
      scheduleExpression: "cron(0 13 ? * MON *)",
      enabled: true,
    });
    await repo.deleteForAccount(tenantId, "111122223333");
    expect(await repo.listForAccount(tenantId, "111122223333")).toEqual([]);
    expect(await repo.listForAccount(tenantId, "444455556666")).toHaveLength(1);
  });

  it("deleteForAgentsNotIn with empty keep-list deletes ALL rows for the account", async () => {
    await repo.upsert(tenantId, "111122223333", "cost-watchdog", "opsybots-cost-watchdog-weekly", {
      scheduleExpression: "cron(0 13 ? * MON *)",
      enabled: true,
    });
    await repo.upsert(tenantId, "111122223333", "iam-auditor", "opsybots-iam-auditor-weekly", {
      scheduleExpression: "cron(0 13 ? * MON *)",
      enabled: true,
    });
    await repo.deleteForAgentsNotIn(tenantId, "111122223333", []);
    expect(await repo.listForAccount(tenantId, "111122223333")).toEqual([]);
  });

  it("deleteForAgentsNotIn with non-empty keep-list removes only un-kept agents", async () => {
    await repo.upsert(tenantId, "111122223333", "cost-watchdog", "opsybots-cost-watchdog-weekly", {
      scheduleExpression: "cron(0 13 ? * MON *)",
      enabled: true,
    });
    await repo.upsert(tenantId, "111122223333", "iam-auditor", "opsybots-iam-auditor-weekly", {
      scheduleExpression: "cron(0 13 ? * MON *)",
      enabled: true,
    });
    await repo.deleteForAgentsNotIn(tenantId, "111122223333", ["cost-watchdog"]);
    const remaining = await repo.listForAccount(tenantId, "111122223333");
    expect(remaining).toHaveLength(1);
    expect(remaining[0]!.agentId).toBe("cost-watchdog");
  });

  it("deleteForAgentsNotIn is scoped to the target account (cross-account isolation)", async () => {
    await repo.upsert(tenantId, "111122223333", "iam-auditor", "opsybots-iam-auditor-weekly", {
      scheduleExpression: "cron(0 13 ? * MON *)",
      enabled: true,
    });
    await repo.upsert(tenantId, "444455556666", "iam-auditor", "opsybots-iam-auditor-weekly", {
      scheduleExpression: "cron(0 13 ? * MON *)",
      enabled: true,
    });
    await repo.deleteForAgentsNotIn(tenantId, "111122223333", []);
    expect(await repo.listForAccount(tenantId, "111122223333")).toEqual([]);
    expect(await repo.listForAccount(tenantId, "444455556666")).toHaveLength(1);
  });
});
