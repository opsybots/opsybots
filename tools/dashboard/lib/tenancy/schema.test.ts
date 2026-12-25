// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { makeTestDb } from "./test/db";
import {
  tenants,
  connectedAccounts,
  users,
  memberships,
  membershipAccountScopes,
  slackDestinations,
  slackDestinationAccounts,
  reportDeliveries,
} from "./schema";
import { eq, sql } from "drizzle-orm";
import { getTableConfig, type PgTable } from "drizzle-orm/pg-core";

describe("schema + migrations", () => {
  it("applies migrations and round-trips a tenant + connected account", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    expect(t!.id).toMatch(/^[0-9a-f-]{36}$/);

    const [a] = await db
      .insert(connectedAccounts)
      .values({
        tenantId: t!.id,
        accountId: "111122223333",
        label: "Prod",
        roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
        externalIdCipher: Buffer.from("cipher"),
        region: "us-east-1",
        resourcePrefix: "opsybots",
      })
      .returning();
    expect(a!.bucket).toBeNull();
    expect(a!.enabledAgents).toBeNull();
    expect(Buffer.isBuffer(a!.externalIdCipher)).toBe(true);

    const rows = await db
      .select()
      .from(connectedAccounts)
      .where(eq(connectedAccounts.tenantId, t!.id));
    expect(rows).toHaveLength(1);
  });

  it("enforces unique (tenant_id, account_id)", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const base = {
      tenantId: t!.id,
      accountId: "111122223333",
      label: "x",
      roleArn: "arn",
      externalIdCipher: Buffer.from("c"),
      region: "us-east-1",
      resourcePrefix: "opsybots",
    };
    await db.insert(connectedAccounts).values(base);
    await expect(db.insert(connectedAccounts).values(base)).rejects.toThrow();
  });

  // Migration 0003 (v0.41.0) dropped these four columns a release after they left this file, and a
  // failed update re-runs the previous release's code against the database it left. That code must
  // not ask Drizzle to select a column the database no longer has, so none of the four may be
  // declared here. dsql-migrations.test.ts pins the same list against 0003 itself.
  it("declares none of the columns the contract migration drops", () => {
    const cols = (t: PgTable) => getTableConfig(t).columns.map((c) => c.name);
    expect(cols(tenants)).not.toContain("status");
    expect(cols(tenants)).not.toContain("demo_expires_at");
    expect(cols(tenants)).not.toContain("wind_down_notified_at");
    expect(cols(connectedAccounts)).not.toContain("template_managed");
  });
});

describe("connected_accounts.managed_by_stack", () => {
  it("connected_accounts declares managed_by_stack, nullable", () => {
    const col = getTableConfig(connectedAccounts).columns.find((c) => c.name === "managed_by_stack");
    expect(col).toBeDefined();
    expect(col!.notNull).toBe(false);
    expect(col!.hasDefault).toBe(false);
  });
});

describe("membership_account_scopes (SF-07)", () => {
  it("cascades grants away when the connected account row is hard-deleted", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [u] = await db
      .insert(users)
      .values({ cognitoSub: "sub-1", email: "a@example.com" })
      .returning();
    const [m] = await db
      .insert(memberships)
      .values({ userId: u!.id, tenantId: t!.id, role: "editor", scoped: true })
      .returning();
    const [acct] = await db
      .insert(connectedAccounts)
      .values({
        tenantId: t!.id,
        accountId: "111111111111",
        label: "prod",
        roleArn: "arn:aws:iam::111111111111:role/r",
        externalIdCipher: Buffer.from("x"),
        region: "us-east-1",
        resourcePrefix: "opsybots",
      })
      .returning();
    await db
      .insert(membershipAccountScopes)
      .values({ membershipId: m!.id, connectedAccountId: acct!.id });

    await db.delete(connectedAccounts).where(eq(connectedAccounts.id, acct!.id));

    expect(await db.select().from(membershipAccountScopes)).toHaveLength(0);
  });

  it("rejects a duplicate grant for the same membership and account", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [u] = await db
      .insert(users)
      .values({ cognitoSub: "sub-2", email: "b@example.com" })
      .returning();
    const [m] = await db
      .insert(memberships)
      .values({ userId: u!.id, tenantId: t!.id, role: "viewer", scoped: true })
      .returning();
    const [acct] = await db
      .insert(connectedAccounts)
      .values({
        tenantId: t!.id,
        accountId: "222222222222",
        label: "sandbox",
        roleArn: "arn:aws:iam::222222222222:role/r",
        externalIdCipher: Buffer.from("x"),
        region: "us-east-1",
        resourcePrefix: "opsybots",
      })
      .returning();
    const row = { membershipId: m!.id, connectedAccountId: acct!.id };
    await db.insert(membershipAccountScopes).values(row);

    await expect(db.insert(membershipAccountScopes).values(row)).rejects.toThrow();
  });

  it("defaults an existing-shaped membership to unscoped", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [u] = await db
      .insert(users)
      .values({ cognitoSub: "sub-3", email: "c@example.com" })
      .returning();
    const [m] = await db
      .insert(memberships)
      .values({ userId: u!.id, tenantId: t!.id, role: "admin" })
      .returning();
    expect(m!.scoped).toBe(false);
  });
});

describe("slack_destinations", () => {
  const channel = (tenantId: string) => ({
    tenantId,
    name: "#ops",
    webhookCipher: Buffer.from("cipher"),
    coverage: "selected" as const,
    revision: 1,
  });

  it("refuses a coverage that is not every or selected", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    await expect(
      db.insert(slackDestinations).values({ ...channel(t!.id), coverage: "all" as "every" }),
    ).rejects.toMatchObject({
      cause: { message: expect.stringContaining("slack_destinations_coverage_check") },
    });
  });

  it("deleting a connected account removes its ticks and keeps the channel", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [acct] = await db
      .insert(connectedAccounts)
      .values({
        tenantId: t!.id,
        accountId: "111111111111",
        label: "prod",
        roleArn: "arn:aws:iam::111111111111:role/r",
        externalIdCipher: Buffer.from("x"),
        region: "us-east-1",
        resourcePrefix: "opsybots",
      })
      .returning();
    const [c] = await db.insert(slackDestinations).values(channel(t!.id)).returning();
    await db
      .insert(slackDestinationAccounts)
      .values({ destinationId: c!.id, connectedAccountId: acct!.id });

    await db.delete(connectedAccounts).where(eq(connectedAccounts.id, acct!.id));

    expect(await db.select().from(slackDestinationAccounts)).toHaveLength(0);
    expect(await db.select().from(slackDestinations)).toHaveLength(1);
  });

  it("deleting a tenant removes its channels and their ticks", async () => {
    const db = await makeTestDb();
    const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const [acct] = await db
      .insert(connectedAccounts)
      .values({
        tenantId: t!.id,
        accountId: "111111111111",
        label: "prod",
        roleArn: "arn:aws:iam::111111111111:role/r",
        externalIdCipher: Buffer.from("x"),
        region: "us-east-1",
        resourcePrefix: "opsybots",
      })
      .returning();
    const [c] = await db.insert(slackDestinations).values(channel(t!.id)).returning();
    await db
      .insert(slackDestinationAccounts)
      .values({ destinationId: c!.id, connectedAccountId: acct!.id });

    await db.delete(tenants).where(eq(tenants.id, t!.id));

    expect(await db.select().from(slackDestinations)).toHaveLength(0);
    expect(await db.select().from(slackDestinationAccounts)).toHaveLength(0);
  });

  // The migration only adds tables, so that v1.7.0 keeps running on the migrated database after a
  // failed update. These are its two writes to what this feature replaces.
  it("v1.7.0's own statements still run", async () => {
    const db = await makeTestDb();
    const [row] = await db.insert(tenants).values({ name: "Acme" }).returning();
    const t = row!.id;

    await db.execute(sql`update tenants set slack_webhook_cipher = '\\x01' where id = ${t}`);
    const insert = sql`insert into report_deliveries (tenant_id, account_id, snapshot_date, channel, recipient_count)
      values (${t}, 'a', '2026-12-21', 'slack', 1)
      on conflict (tenant_id, account_id, snapshot_date, channel) do nothing`;
    await db.execute(insert);
    await db.execute(insert);

    expect(await db.select().from(reportDeliveries)).toHaveLength(1);
  });
});
