// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { and, eq } from "drizzle-orm";
import { makeTestDb } from "./test/db";
import {
  connectedAccounts,
  reportDeliveries,
  slackDestinationAccounts,
  slackDestinations,
  tenants,
} from "./schema";
import { makeSlackChannelsRepo, type SlackWrite } from "./slack-channels-repo";
import type { SecretCrypto } from "./crypto";
import type { TenancyDb } from "./db";

// Fake crypto, no KMS. It flips every byte so that stored bytes which equal the URL mean the
// repository skipped encryption; the suite's shared identity stub could not tell.
const flip = (b: Buffer) => Buffer.from(b.map((x) => x ^ 0xff));
const stubCrypto: SecretCrypto = {
  encrypt: async (s) => flip(Buffer.from(s, "utf8")),
  decrypt: async (b) => flip(Buffer.from(b)).toString("utf8"),
};

const ONE = "https://hooks.slack.com/services/example/one";
const TWO = "https://hooks.slack.com/services/example/two";
const A = "111111111111";
const B = "222222222222";
const WEEK = "2026-12-21";
const T1 = new Date("2026-12-21T10:00:00Z");
const T2 = new Date("2026-12-21T11:00:00Z");
const MISSING = "00000000-0000-4000-8000-000000000000";

async function addTenant(db: TenancyDb, name = "Acme") {
  const [t] = await db.insert(tenants).values({ name }).returning();
  return t!.id;
}

async function addAccount(db: TenancyDb, tenantId: string, accountId: string, status = "active") {
  await db.insert(connectedAccounts).values({
    tenantId,
    accountId,
    label: `acct ${accountId}`,
    roleArn: `arn:aws:iam::${accountId}:role/r`,
    externalIdCipher: Buffer.from("x"),
    region: "us-east-1",
    resourcePrefix: "opsybots",
    status,
  });
}

async function setup(crypto: SecretCrypto = stubCrypto) {
  const db = await makeTestDb();
  const repo = makeSlackChannelsRepo({ db, crypto });
  const tid = await addTenant(db);
  await addAccount(db, tid, B);
  await addAccount(db, tid, A);
  return { db, repo, tid };
}

function ok(w: SlackWrite) {
  if (!w.ok) throw new Error(`expected ok, got ${w.reason}`);
  return w;
}

const selected = (accountIds: string[], name = "Ops", url = ONE) => ({
  name,
  url,
  coverage: "selected" as const,
  accountIds,
});
const every = (name = "All", url = ONE) => ({
  name,
  url,
  coverage: "every" as const,
  accountIds: [],
});

const rowOf = async (db: TenancyDb, id: string) =>
  (await db.select().from(slackDestinations).where(eq(slackDestinations.id, id)))[0]!;
const ledger = (db: TenancyDb, tid: string) =>
  db.select().from(reportDeliveries).where(eq(reportDeliveries.tenantId, tid));

describe("slack-channels-repo", () => {
  it("creates a channel and lists it, without the URL or its ciphertext", async () => {
    const { db, repo, tid } = await setup();
    const made = ok(await repo.create(tid, selected([B, A])));
    expect(made.added).toEqual([A, B]);
    expect(made.removed).toEqual([]);

    const list = await repo.list(tid);
    expect(list).toEqual([
      {
        id: made.id,
        name: "Ops",
        coverage: "selected",
        accountIds: [A, B],
        revision: 1,
        lastPostedAt: null,
        testedAt: null,
        failingSince: null,
        lastError: null,
        retryAt: null,
      },
    ]);
    expect(JSON.stringify(list)).not.toContain(ONE);
    expect(JSON.stringify(list).toLowerCase()).not.toContain("cipher");
    const stored = (await rowOf(db, made.id)).webhookCipher;
    expect(stored.toString("utf8")).not.toContain("hooks.slack.com");
    expect(await repo.forTest(tid, made.id)).toEqual({ url: ONE, revision: 1 });
  });

  it("lists oldest first, only this tenant's channels", async () => {
    const { db, repo, tid } = await setup();
    const other = await addTenant(db, "Other");
    const first = ok(await repo.create(tid, every("first")));
    const second = ok(await repo.create(tid, selected([A], "second", TWO)));
    ok(await repo.create(other, every("theirs")));
    await db
      .update(slackDestinations)
      .set({ createdAt: T1 })
      .where(eq(slackDestinations.id, second.id));
    await db
      .update(slackDestinations)
      .set({ createdAt: T2 })
      .where(eq(slackDestinations.id, first.id));

    const list = await repo.list(tid);
    expect(list.map((c) => [c.name, c.accountIds])).toEqual([
      ["second", [A]],
      ["first", []],
    ]);
  });

  it("drops another tenant's account id and writes nothing when none is left", async () => {
    const { db, repo, tid } = await setup();
    const other = await addTenant(db, "Other");
    await addAccount(db, other, "333333333333");

    expect(await repo.create(tid, selected(["333333333333"]))).toEqual({
      ok: false,
      reason: "no-accounts",
    });
    expect(await db.select().from(slackDestinations)).toEqual([]);
    expect(await db.select().from(slackDestinationAccounts)).toEqual([]);

    const made = ok(await repo.create(tid, selected([A, "333333333333"])));
    expect(made.added).toEqual([A]);
    expect(await db.select().from(slackDestinationAccounts)).toHaveLength(1);
  });

  it("updates on the current revision and reports what changed", async () => {
    const { db, repo, tid } = await setup();
    const { id } = ok(await repo.create(tid, selected([A])));

    const w = ok(await repo.update(tid, id, 1, { ...selected([B], "Renamed"), url: undefined }));
    expect(w).toEqual({ ok: true, id, added: [B], removed: [A] });
    const [c] = await repo.list(tid);
    expect(c).toMatchObject({ name: "Renamed", revision: 2, accountIds: [B] });
    expect(await db.select().from(slackDestinationAccounts)).toHaveLength(1);
  });

  it("keeps a disabled account ticked through an edit", async () => {
    const { db, repo, tid } = await setup();
    const { id } = ok(await repo.create(tid, selected([A])));
    await db.update(connectedAccounts).set({ status: "disabled" });

    const w = ok(await repo.update(tid, id, 1, { ...selected([A]), url: undefined }));
    expect(w).toMatchObject({ added: [], removed: [] });
    expect((await repo.list(tid))[0]!.accountIds).toEqual([A]);
  });

  it("refuses an old revision, and an unknown or foreign id, changing nothing", async () => {
    const { db, repo, tid } = await setup();
    const other = await addTenant(db, "Other");
    const { id } = ok(await repo.create(tid, selected([A])));
    ok(await repo.update(tid, id, 1, { ...selected([A]), url: undefined }));
    const before = await rowOf(db, id);

    const stale = { ok: false, reason: "stale" };
    expect(await repo.update(tid, id, 1, selected([B], "Renamed", TWO))).toEqual(stale);
    // An old revision answers stale even when its accounts are also bad.
    expect(await repo.update(tid, id, 1, selected([], "Renamed", TWO))).toEqual(stale);
    expect(await repo.update(tid, MISSING, 1, selected([B]))).toEqual({
      ok: false,
      reason: "missing",
    });
    expect(await repo.update(other, id, 2, every("Stolen", TWO))).toEqual({
      ok: false,
      reason: "missing",
    });
    expect(await rowOf(db, id)).toEqual(before);
    expect((await repo.list(tid))[0]!.accountIds).toEqual([A]);
  });

  it("rolls the whole update back when a selected channel would have no account", async () => {
    const { db, repo, tid } = await setup();
    const { id } = ok(await repo.create(tid, selected([A])));
    const before = await rowOf(db, id);

    expect(await repo.update(tid, id, 1, selected(["333333333333"], "Renamed", TWO))).toEqual({
      ok: false,
      reason: "no-accounts",
    });
    expect(await rowOf(db, id)).toEqual(before);
    expect((await repo.list(tid))[0]!.accountIds).toEqual([A]);
  });

  async function failedAndTested() {
    const s = await setup();
    const { id } = ok(await s.repo.create(s.tid, selected([A])));
    await s.repo.recordTest({ tenantId: s.tid, id, revision: 1, at: T1 });
    await s.repo.recordFailure({
      tenantId: s.tid,
      id,
      revision: 1,
      error: "no_service",
      retryAt: T2,
      at: T1,
    });
    return { ...s, id };
  }

  it("keeps the ciphertext and the failure, and ends the retry wait, on an update without a URL", async () => {
    const { db, repo, tid, id } = await failedAndTested();
    const before = await rowOf(db, id);

    ok(await repo.update(tid, id, 1, { ...selected([A], "Renamed"), url: undefined }));
    const after = await rowOf(db, id);
    expect(after.webhookCipher).toEqual(before.webhookCipher);
    expect(after).toMatchObject({
      testedAt: T1,
      failingSince: T1,
      lastError: "no_service",
      retryAt: null,
    });
  });

  it("clears the failure and the test on an update with a URL", async () => {
    const { db, repo, tid, id } = await failedAndTested();

    ok(await repo.update(tid, id, 1, selected([A], "Ops", TWO)));
    expect(await rowOf(db, id)).toMatchObject({
      testedAt: null,
      failingSince: null,
      lastError: null,
      retryAt: null,
    });
    expect(await repo.forTest(tid, id)).toEqual({ url: TWO, revision: 2 });
  });

  it("clears the failure at once on a successful test, on the current revision only", async () => {
    const { db, repo, tid, id } = await failedAndTested();
    const failed = await rowOf(db, id);

    await repo.recordTest({ tenantId: tid, id, revision: 0, at: T2 });
    expect(await rowOf(db, id)).toEqual(failed);

    await repo.recordTest({ tenantId: tid, id, revision: 1, at: T2 });
    expect(await rowOf(db, id)).toMatchObject({
      testedAt: T2,
      failingSince: null,
      lastError: null,
      retryAt: null,
      revision: 1,
    });
  });

  it("deletes the ticks going from selected to every", async () => {
    const { db, repo, tid } = await setup();
    const { id } = ok(await repo.create(tid, selected([A, B])));

    const w = ok(await repo.update(tid, id, 1, { ...every(), url: undefined }));
    expect(w).toMatchObject({ added: [], removed: [A, B] });
    expect(await db.select().from(slackDestinationAccounts)).toEqual([]);
    expect((await repo.list(tid))[0]).toMatchObject({ coverage: "every", accountIds: [] });
  });

  it("removes a channel and its ticks, only for its own tenant", async () => {
    const { db, repo, tid } = await setup();
    const other = await addTenant(db, "Other");
    const { id } = ok(await repo.create(tid, selected([A])));

    expect(await repo.remove(other, id)).toBeNull();
    expect(await repo.list(tid)).toHaveLength(1);
    expect(await repo.remove(tid, id)).toEqual({
      name: "Ops",
      coverage: "selected",
      accountIds: [A],
    });
    expect(await repo.list(tid)).toEqual([]);
    expect(await db.select().from(slackDestinationAccounts)).toEqual([]);
    expect(await repo.remove(tid, id)).toBeNull();
  });

  it("says which accounts a removed channel had, sorted, and none for 'every'", async () => {
    const { db, repo, tid } = await setup();
    const some = ok(await repo.create(tid, selected([B, A])));
    const all = ok(await repo.create(tid, every("All", TWO)));
    await db.update(connectedAccounts).set({ status: "disabled" });

    expect(await repo.remove(tid, some.id)).toEqual({
      name: "Ops",
      coverage: "selected",
      accountIds: [A, B],
    });
    expect(await repo.remove(tid, all.id)).toEqual({
      name: "All",
      coverage: "every",
      accountIds: [],
    });
  });

  it("keeps an emptied channel, which does not post to a reconnected account", async () => {
    const { db, repo, tid } = await setup();
    const { id } = ok(await repo.create(tid, selected([A])));
    await db
      .delete(connectedAccounts)
      .where(and(eq(connectedAccounts.tenantId, tid), eq(connectedAccounts.accountId, A)));

    expect((await repo.list(tid))[0]).toMatchObject({ id, accountIds: [] });
    await addAccount(db, tid, A);
    expect((await repo.list(tid))[0]!.accountIds).toEqual([]);
    expect(await repo.forPost(tid, id, A)).toBeNull();
  });

  it("names the channel that already uses a URL, skipping one that cannot be decrypted", async () => {
    const BROKEN = "https://hooks.slack.com/services/example/two";
    const crypto: SecretCrypto = {
      encrypt: stubCrypto.encrypt,
      decrypt: async (b) => {
        const url = await stubCrypto.decrypt(b);
        if (url === BROKEN) throw new Error("cannot decrypt");
        return url;
      },
    };
    const { db, repo, tid } = await setup(crypto);
    const other = await addTenant(db, "Other");
    const bad = ok(await repo.create(tid, every("Broken", BROKEN)));
    const good = ok(await repo.create(tid, every("Good", ONE)));
    ok(await repo.create(other, every("Theirs", ONE)));
    await db
      .update(slackDestinations)
      .set({ createdAt: T1 })
      .where(eq(slackDestinations.id, bad.id));

    expect(await repo.urlInUse(tid, ONE)).toBe("Good");
    expect(await repo.urlInUse(tid, ONE, good.id)).toBeNull();
    expect(await repo.urlInUse(tid, `${ONE}x`)).toBeNull();
    await expect(repo.forTest(tid, bad.id)).rejects.toThrow("cannot decrypt");
    await expect(repo.forPost(tid, bad.id, A)).rejects.toThrow("cannot decrypt");
  });

  it("decrypts a few at a time, and names the oldest that uses the URL", async () => {
    let running = 0;
    let most = 0;
    const crypto: SecretCrypto = {
      encrypt: stubCrypto.encrypt,
      decrypt: async (b) => {
        const url = await stubCrypto.decrypt(b);
        most = Math.max(most, ++running);
        // The oldest row with the URL answers last.
        await new Promise((resolve) => setTimeout(resolve, url === `${ONE}#first` ? 20 : 1));
        running--;
        return url.replace("#first", "");
      },
    };
    const { db, repo, tid } = await setup(crypto);
    for (let i = 0; i < 25; i++) {
      const url = i === 12 ? `${ONE}#first` : i === 13 ? ONE : `${TWO}${i}`;
      const { id } = ok(await repo.create(tid, every(`c${i}`, url)));
      await db
        .update(slackDestinations)
        .set({ createdAt: new Date(T1.getTime() + i * 1000) })
        .where(eq(slackDestinations.id, id));
    }

    expect(await repo.urlInUse(tid, ONE)).toBe("c12");
    expect(most).toBeGreaterThan(1);
    expect(most).toBeLessThanOrEqual(8);
  });

  it("gives a URL to post to only for a covered, active account of this tenant", async () => {
    const { db, repo, tid } = await setup();
    const other = await addTenant(db, "Other");
    await addAccount(db, other, A);
    await addAccount(db, other, "333333333333");
    const some = ok(await repo.create(tid, selected([A])));
    const all = ok(await repo.create(tid, every("All", TWO)));

    expect(await repo.forPost(tid, some.id, A)).toEqual({ url: ONE, revision: 1 });
    expect(await repo.forPost(tid, some.id, B)).toBeNull(); // unticked
    expect(await repo.forPost(tid, all.id, A)).toEqual({ url: TWO, revision: 1 });
    expect(await repo.forPost(tid, all.id, B)).toEqual({ url: TWO, revision: 1 });
    expect(await repo.forPost(tid, all.id, "333333333333")).toBeNull(); // not this tenant's
    expect(await repo.forPost(other, some.id, A)).toBeNull();
    expect(await repo.forPost(other, all.id, A)).toBeNull();
    expect(await repo.forTest(other, all.id)).toBeNull();

    await db.update(connectedAccounts).set({ status: "disabled" });
    expect(await repo.forPost(tid, some.id, A)).toBeNull();
    expect(await repo.forPost(tid, all.id, A)).toBeNull();
    await db.update(connectedAccounts).set({ status: "active" });

    await repo.remove(tid, some.id);
    expect(await repo.forPost(tid, some.id, A)).toBeNull();
  });

  it("records a post once, and on the current revision marks the URL as working", async () => {
    const { db, repo, tid, id } = await failedAndTested();
    const post = { tenantId: tid, id, revision: 1, accountId: A, week: WEEK, at: T2 };
    await repo.recordPost(post);
    await repo.recordPost(post);

    const rows = await ledger(db, tid);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      accountId: A,
      snapshotDate: WEEK,
      channel: `slack:${id}`,
      recipientCount: 1,
    });
    expect(await rowOf(db, id)).toMatchObject({
      lastPostedAt: T2,
      testedAt: T2,
      failingSince: null,
      lastError: null,
      retryAt: null,
      revision: 1,
    });
  });

  it("records no post when the channel cannot be updated", async () => {
    const { db, repo, tid } = await setup();
    const { id } = ok(await repo.create(tid, selected([A])));
    // The ledger row does not take the time, so only the channel's update throws.
    const at = new Date(Number.NaN);
    await expect(
      repo.recordPost({ tenantId: tid, id, revision: 1, accountId: A, week: WEEK, at }),
    ).rejects.toThrow();
    expect(await ledger(db, tid)).toEqual([]);
  });

  it("keeps the first failure time and leaves the revision alone", async () => {
    const { db, repo, tid, id } = await failedAndTested();
    await repo.recordFailure({
      tenantId: tid,
      id,
      revision: 1,
      error: "http_500",
      retryAt: null,
      at: T2,
    });
    expect(await rowOf(db, id)).toMatchObject({
      failingSince: T1,
      lastError: "http_500",
      retryAt: null,
      revision: 1,
    });
  });

  async function edited() {
    const s = await failedAndTested();
    ok(await s.repo.update(s.tid, s.id, 1, { ...selected([A], "Renamed"), url: undefined }));
    return { ...s, before: await rowOf(s.db, s.id) };
  }

  it("leaves a channel alone when a failure is recorded on an old revision", async () => {
    const { db, repo, tid, id, before } = await edited();
    await repo.recordFailure({
      tenantId: tid,
      id,
      revision: 1,
      error: "http_500",
      retryAt: null,
      at: T2,
    });
    expect(await rowOf(db, id)).toEqual(before);
  });

  it("records a post on an old revision as sent, leaving the URL's state alone", async () => {
    const { db, repo, tid, id, before } = await edited();
    await repo.recordPost({ tenantId: tid, id, revision: 1, accountId: A, week: WEEK, at: T2 });
    expect(await rowOf(db, id)).toEqual({ ...before, lastPostedAt: T2 });
    expect(before).toMatchObject({
      revision: 2,
      testedAt: T1,
      failingSince: T1,
      lastError: "no_service",
      retryAt: null,
    });
    expect(await ledger(db, tid)).toHaveLength(1);
  });

  it("keeps the last post but not the test when the URL is replaced", async () => {
    const { db, repo, tid } = await setup();
    const { id } = ok(await repo.create(tid, selected([A])));
    await repo.recordPost({ tenantId: tid, id, revision: 1, accountId: A, week: WEEK, at: T1 });

    ok(await repo.update(tid, id, 1, selected([A], "Ops", TWO)));
    expect(await rowOf(db, id)).toMatchObject({ lastPostedAt: T1, testedAt: null });
  });

  it("does not let another tenant record on a channel", async () => {
    const { db, repo, tid, id } = await failedAndTested();
    const other = await addTenant(db, "Other");
    const before = await rowOf(db, id);
    const p = { tenantId: other, id, revision: 1, at: T2 };

    await repo.recordTest(p);
    await repo.recordFailure({ ...p, error: "http_500", retryAt: null });
    await repo.recordPost({ ...p, accountId: A, week: WEEK });
    expect(await rowOf(db, id)).toEqual(before);
    expect(await ledger(db, tid)).toEqual([]);
  });
});
