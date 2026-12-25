// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { eq } from "drizzle-orm";
import { makeTestDb, stubCrypto } from "./test/db";
import {
  agentSchedules,
  connectedAccounts,
  memberships,
  membershipAccountScopes,
  slackDestinationAccounts,
  slackDestinations,
  tenants,
  users,
} from "./schema";
import {
  decodeBackup,
  encodeBackup,
  findTenantsForAccount,
  readAccountBackup,
  removeAccount,
  restoreAccount,
} from "./account-removal";
import type { TenancyDb } from "./db";
import { makeSlackChannelsRepo } from "./slack-channels-repo";

const ACCOUNT = "123456789012";
const OTHER_ACCOUNT = "210987654321";
const URL_ONE = "https://hooks.slack.com/services/example/one";
const URL_TWO = "https://hooks.slack.com/services/example/two";

async function seed(db: TenancyDb) {
  const [t] = await db.insert(tenants).values({ name: "Hub" }).returning();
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
      accountId: ACCOUNT,
      label: "hub",
      roleArn: `arn:aws:iam::${ACCOUNT}:role/example-dashboard-reader`,
      externalIdCipher: Buffer.from([1, 2, 3, 250]),
      region: "us-east-1",
      resourcePrefix: "example",
      enabledAgents: ["cost-watchdog"],
      lastSweptAt: new Date("2026-09-14T10:00:00Z"),
    })
    .returning();
  await db
    .insert(membershipAccountScopes)
    .values({ membershipId: m!.id, connectedAccountId: acct!.id });
  await db.insert(agentSchedules).values({
    tenantId: t!.id,
    accountId: ACCOUNT,
    agentId: "cost-watchdog",
    ruleName: "example-cost-watchdog-us-east-1",
    scheduleExpression: "cron(0 13 ? * MON *)",
  });
  return { tenantId: t!.id };
}

async function snapshot(db: TenancyDb, tenantId: string) {
  return {
    accounts: await db.select().from(connectedAccounts).where(eq(connectedAccounts.tenantId, tenantId)),
    grants: await db.select().from(membershipAccountScopes),
    schedules: await db.select().from(agentSchedules).where(eq(agentSchedules.tenantId, tenantId)),
  };
}

describe("account removal", () => {
  it("reads nothing for an account that is not connected", async () => {
    const db = await makeTestDb();
    const { tenantId } = await seed(db);
    expect(await readAccountBackup(db, tenantId, "111111111111")).toBeNull();
  });

  it("finds the tenants an account is connected on", async () => {
    const db = await makeTestDb();
    const { tenantId } = await seed(db);
    expect(await findTenantsForAccount(db, ACCOUNT)).toEqual([tenantId]);
    expect(await findTenantsForAccount(db, "111111111111")).toEqual([]);
  });

  it("removes the row, its grants and its schedules, and returns a backup of them", async () => {
    const db = await makeTestDb();
    const { tenantId } = await seed(db);
    const backup = await removeAccount(db, tenantId, ACCOUNT);
    expect(backup?.account).toMatchObject({ accountId: ACCOUNT, resourcePrefix: "example" });
    expect(backup?.grants).toHaveLength(1);
    expect(backup?.schedules).toHaveLength(1);
    expect(await snapshot(db, tenantId)).toEqual({ accounts: [], grants: [], schedules: [] });
  });

  it("restores exactly what it removed, through the encoded form", async () => {
    const db = await makeTestDb();
    const { tenantId } = await seed(db);
    const before = await snapshot(db, tenantId);
    const backup = await removeAccount(db, tenantId, ACCOUNT);
    await restoreAccount(db, decodeBackup(encodeBackup(backup!)));
    expect(await snapshot(db, tenantId)).toEqual(before);
  });

  it("refuses to restore over a live connection and leaves nothing half-written", async () => {
    const db = await makeTestDb();
    const { tenantId } = await seed(db);
    const backup = await removeAccount(db, tenantId, ACCOUNT);
    await db.insert(connectedAccounts).values({
      tenantId,
      accountId: ACCOUNT,
      label: "hub",
      roleArn: `arn:aws:iam::${ACCOUNT}:role/hub-dashboard-reader`,
      externalIdCipher: Buffer.from("n"),
      region: "us-east-1",
      resourcePrefix: "hub",
    });
    await expect(restoreAccount(db, backup!)).rejects.toThrow();
    const after = await snapshot(db, tenantId);
    expect(after.accounts.map((a) => a.resourcePrefix)).toEqual(["hub"]);
    expect(after.grants).toEqual([]);
    expect(after.schedules).toEqual([]);
  });

  it("rejects a string that is not a backup", () => {
    expect(() => decodeBackup(Buffer.from('{"hello":1}').toString("base64"))).toThrow(
      "not an account backup",
    );
  });
});

/** The seeded account ticked on one "selected" channel. */
async function seedChannel(db: TenancyDb) {
  const { tenantId } = await seed(db);
  const repo = makeSlackChannelsRepo({ db, crypto: stubCrypto });
  const made = await repo.create(tenantId, {
    name: "Client A",
    coverage: "selected",
    accountIds: [ACCOUNT],
    url: URL_ONE,
  });
  if (!made.ok) throw new Error(made.reason);
  return { tenantId, repo, channelId: made.id };
}

const ticksIn = (db: TenancyDb) => db.select().from(slackDestinationAccounts);

describe("account removal and its Slack channels", () => {
  it("backs up each tick with its channel's revision, and no webhook", async () => {
    const db = await makeTestDb();
    const { tenantId, channelId } = await seedChannel(db);
    const [tick] = await ticksIn(db);
    const backup = await removeAccount(db, tenantId, ACCOUNT);
    expect(backup?.slackTicks).toEqual([
      {
        id: tick!.id,
        destinationId: channelId,
        revision: 1,
        createdAt: tick!.createdAt.toISOString(),
      },
    ]);
    const [channel] = await db.select().from(slackDestinations);
    const decoded = Buffer.from(encodeBackup(backup!), "base64").toString("utf8");
    for (const secret of [
      URL_ONE,
      channel!.webhookCipher.toString("utf8"),
      channel!.webhookCipher.toString("base64"),
      "webhookCipher",
    ]) {
      expect(decoded).not.toContain(secret);
    }
  });

  it("puts back the same tick when the channel is as it was", async () => {
    const db = await makeTestDb();
    const { tenantId, repo, channelId } = await seedChannel(db);
    const before = await ticksIn(db);
    const backup = await removeAccount(db, tenantId, ACCOUNT);
    expect(await ticksIn(db)).toEqual([]);
    const result = await restoreAccount(db, decodeBackup(encodeBackup(backup!)));
    expect(result).toEqual({ skippedSlackChannels: 0 });
    expect(await ticksIn(db)).toEqual(before);
    expect(await repo.forPost(tenantId, channelId, ACCOUNT)).toMatchObject({ url: URL_ONE });
  });

  it("restores a backup from before there were Slack channels", async () => {
    const db = await makeTestDb();
    const { tenantId } = await seed(db);
    const backup = await removeAccount(db, tenantId, ACCOUNT);
    delete backup!.slackTicks;
    expect(await restoreAccount(db, decodeBackup(encodeBackup(backup!)))).toEqual({
      skippedSlackChannels: 0,
    });
    expect((await snapshot(db, tenantId)).accounts).toHaveLength(1);
  });

  it("never sends the account's brief to a channel repointed at someone else meanwhile", async () => {
    const db = await makeTestDb();
    const { tenantId, repo, channelId } = await seedChannel(db);
    await db.insert(connectedAccounts).values({
      tenantId,
      accountId: OTHER_ACCOUNT,
      label: "client b",
      roleArn: `arn:aws:iam::${OTHER_ACCOUNT}:role/example-dashboard-reader`,
      externalIdCipher: Buffer.from("x"),
      region: "us-east-1",
      resourcePrefix: "example",
    });
    const backup = await removeAccount(db, tenantId, ACCOUNT);
    const edit = await repo.update(tenantId, channelId, 1, {
      name: "Client B",
      coverage: "selected",
      accountIds: [OTHER_ACCOUNT],
      url: URL_TWO,
    });
    expect(edit.ok).toBe(true);

    expect(await restoreAccount(db, backup!)).toEqual({ skippedSlackChannels: 1 });

    expect(await repo.forPost(tenantId, channelId, ACCOUNT)).toBeNull();
    expect(await repo.forPost(tenantId, channelId, OTHER_ACCOUNT)).toMatchObject({ url: URL_TWO });
    expect((await repo.list(tenantId))[0]!.accountIds).toEqual([OTHER_ACCOUNT]);
  });

  type Change = (p: Awaited<ReturnType<typeof seedChannel>> & { db: TenancyDb }) => Promise<unknown>;
  const changes: [string, Change][] = [
    ["deleted", ({ repo, tenantId, channelId }) => repo.remove(tenantId, channelId)],
    [
      "given a new URL",
      ({ db }) =>
        db
          .update(slackDestinations)
          .set({ webhookCipher: Buffer.from("replaced"), revision: 2 }),
    ],
    // The next two keep the revision, so only the check they name can catch them.
    ["set to every account", ({ db }) => db.update(slackDestinations).set({ coverage: "every" })],
    [
      "on another tenant",
      async ({ db }) => {
        const [other] = await db.insert(tenants).values({ name: "Other" }).returning();
        await db.update(slackDestinations).set({ tenantId: other!.id });
      },
    ],
  ];

  it.each(changes)("restores the account and skips a channel %s since", async (_name, change) => {
    const db = await makeTestDb();
    const seeded = await seedChannel(db);
    const backup = await removeAccount(db, seeded.tenantId, ACCOUNT);
    await change({ ...seeded, db });
    expect(await restoreAccount(db, backup!)).toEqual({ skippedSlackChannels: 1 });
    expect(await ticksIn(db)).toEqual([]);
    expect((await snapshot(db, seeded.tenantId)).accounts).toHaveLength(1);
  });

  it("restores the account and skips a channel only renamed since", async () => {
    const db = await makeTestDb();
    const { tenantId, repo, channelId } = await seedChannel(db);
    await db.insert(connectedAccounts).values({
      tenantId,
      accountId: OTHER_ACCOUNT,
      label: "client b",
      roleArn: `arn:aws:iam::${OTHER_ACCOUNT}:role/example-dashboard-reader`,
      externalIdCipher: Buffer.from("x"),
      region: "us-east-1",
      resourcePrefix: "example",
    });
    // A second account, so that the channel can still be saved once the first is removed.
    const fields = { coverage: "selected" as const, accountIds: [OTHER_ACCOUNT] };
    const widened = await repo.update(tenantId, channelId, 1, {
      ...fields,
      name: "Client A",
      accountIds: [ACCOUNT, OTHER_ACCOUNT],
    });
    expect(widened.ok).toBe(true);
    const backup = await removeAccount(db, tenantId, ACCOUNT);
    const renamed = await repo.update(tenantId, channelId, 2, { ...fields, name: "Renamed" });
    expect(renamed).toMatchObject({ ok: true, added: [], removed: [] });

    expect(await restoreAccount(db, backup!)).toEqual({ skippedSlackChannels: 1 });

    expect((await repo.list(tenantId))[0]!.accountIds).toEqual([OTHER_ACCOUNT]);
    expect((await snapshot(db, tenantId)).accounts).toHaveLength(2);
  });

  it("puts back the untouched channel's tick beside a skipped one", async () => {
    const db = await makeTestDb();
    const { tenantId, repo, channelId } = await seedChannel(db);
    const second = await repo.create(tenantId, {
      name: "Second",
      coverage: "selected",
      accountIds: [ACCOUNT],
      url: URL_TWO,
    });
    if (!second.ok) throw new Error(second.reason);
    const backup = await removeAccount(db, tenantId, ACCOUNT);
    await repo.remove(tenantId, second.id);
    expect(await restoreAccount(db, backup!)).toEqual({ skippedSlackChannels: 1 });
    expect((await ticksIn(db)).map((t) => t.destinationId)).toEqual([channelId]);
  });
});
