// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { withTx } from "@/lib/tenancy/db";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { releaseCheck } from "@/lib/tenancy/schema";
import { makeReleaseCheckRepo } from "./release-check-repo";
import { parseReleaseIndex, type ReleaseIndex } from "./release-index";
import type { StoredAccountVersion } from "./account-versions";

/** A real index, parsed the way the dashboard parses the live one. */
function index(): ReleaseIndex {
  const parsed = parseReleaseIndex(
    JSON.parse(readFileSync(join(__dirname, "test", "index-v0.42.0.json"), "utf8")),
  );
  if (!parsed) throw new Error("the fixture index must parse");
  return parsed;
}

const T1 = new Date("2026-10-19T10:00:00.000Z");
const T2 = new Date("2026-10-19T11:30:00.000Z");
const T3 = new Date("2026-10-19T12:45:00.000Z");

function account(id: string, lowest = "v0.42.0"): StoredAccountVersion {
  return {
    connectedAccountId: id,
    awsAccountId: "111122223333",
    lowest,
    readAt: "2026-10-19T09:00:00Z",
  };
}

describe("release_check repo (check-in and updates spec 4.4)", () => {
  it("reads null before any write", async () => {
    const repo = makeReleaseCheckRepo(await makeTestDb());
    expect(await repo.read()).toBeNull();
  });

  it("writeIndex stores the parsed index and its time, and nothing else", async () => {
    const repo = makeReleaseCheckRepo(await makeTestDb());
    await repo.writeIndex(index(), T1);
    expect(await repo.read()).toEqual({
      index: index(),
      indexCheckedAt: T1,
      lastError: null,
      accounts: null,
      accountsReadBy: null,
    });
  });

  it("writeError stores only the error text", async () => {
    const repo = makeReleaseCheckRepo(await makeTestDb());
    await repo.writeError("index-unreachable", T1);
    expect(await repo.read()).toEqual({
      index: null,
      indexCheckedAt: null,
      lastError: "index-unreachable",
      accounts: null,
      accountsReadBy: null,
    });
  });

  it("writeError(null) clears the error and touches no other column", async () => {
    const repo = makeReleaseCheckRepo(await makeTestDb());
    const entries = [account("acct-a")];
    await repo.writeIndex(index(), T1);
    await repo.writeAccounts(entries, "v0.43.0", T2);
    await repo.writeError("index:http-503", T2);
    await repo.writeError(null, T3);
    expect(await repo.read()).toEqual({
      index: index(),
      indexCheckedAt: T1,
      lastError: null,
      accounts: entries,
      accountsReadBy: "v0.43.0",
    });
  });

  it("writeError(null) stamps updated_at, and on an empty table creates the row with no error", async () => {
    const db = await makeTestDb();
    const repo = makeReleaseCheckRepo(db);
    await repo.writeError(null, T3);
    expect(await repo.read()).toEqual({
      index: null,
      indexCheckedAt: null,
      lastError: null,
      accounts: null,
      accountsReadBy: null,
    });
    const [row] = await db.select().from(releaseCheck);
    expect(row!.updatedAt).toEqual(T3);
  });

  it("writeAccounts stores the entries and who read them, and nothing else", async () => {
    const repo = makeReleaseCheckRepo(await makeTestDb());
    const entries = [account("acct-a"), account("acct-b", "unknown")];
    await repo.writeAccounts(entries, "v0.43.0", T1);
    expect(await repo.read()).toEqual({
      index: null,
      indexCheckedAt: null,
      lastError: null,
      accounts: entries,
      accountsReadBy: "v0.43.0",
    });
  });

  it("never lets one writer overwrite another writer's columns", async () => {
    const repo = makeReleaseCheckRepo(await makeTestDb());
    const entries = [account("acct-a")];
    await repo.writeIndex(index(), T1);
    await repo.writeError("index:timeout", T2);
    await repo.writeAccounts(entries, "v0.43.0", T3);
    // A second index write replaces the index and its time, and leaves the other writers' columns.
    const later = new Date("2026-10-20T10:00:00.000Z");
    await repo.writeIndex(index(), later);
    expect(await repo.read()).toEqual({
      index: index(),
      indexCheckedAt: later,
      lastError: "index:timeout",
      accounts: entries,
      accountsReadBy: "v0.43.0",
    });
  });

  it("leaves the check-in time an earlier version stored, for a rollback to it", async () => {
    const db = await makeTestDb();
    await db.insert(releaseCheck).values({ id: "install", checkinAt: T1 });
    const repo = makeReleaseCheckRepo(db);
    await repo.writeIndex(index(), T2);
    await repo.writeError(null, T2);
    await repo.writeAccounts([account("acct-a")], "v2.0.0", T2);
    await repo.mergeAccount(account("acct-b"), T3);
    const [row] = await db.select().from(releaseCheck);
    expect(row!.checkinAt).toEqual(T1);
  });

  it("keeps a single row however many writes arrive", async () => {
    const db = await makeTestDb();
    const repo = makeReleaseCheckRepo(db);
    await repo.writeIndex(index(), T1);
    await repo.writeError("e", T3);
    await repo.writeAccounts([], "v0.43.0", T3);
    await repo.mergeAccount(account("acct-a"), T3);
    const rows = await db.select().from(releaseCheck);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.id).toBe("install");
  });

  it("stamps updated_at with the time of the latest write", async () => {
    const db = await makeTestDb();
    const repo = makeReleaseCheckRepo(db);
    await repo.writeIndex(index(), T1);
    await repo.writeError("e", T2);
    const [row] = await db.select().from(releaseCheck);
    expect(row!.updatedAt).toEqual(T2);
  });

  describe("mergeAccount", () => {
    it("starts the list when there is none", async () => {
      const repo = makeReleaseCheckRepo(await makeTestDb());
      await repo.mergeAccount(account("acct-a"), T1);
      expect((await repo.read())!.accounts).toEqual([account("acct-a")]);
    });

    it("replaces the entry with the same connectedAccountId and keeps the rest", async () => {
      const repo = makeReleaseCheckRepo(await makeTestDb());
      await repo.writeAccounts([account("acct-a"), account("acct-b"), account("acct-c")], "v0.43.0", T1);
      await repo.mergeAccount(account("acct-b", "v0.41.0"), T2);
      expect((await repo.read())!.accounts).toEqual([
        account("acct-a"),
        account("acct-b", "v0.41.0"),
        account("acct-c"),
      ]);
    });

    it("adds an entry for an account not yet in the list", async () => {
      const repo = makeReleaseCheckRepo(await makeTestDb());
      await repo.writeAccounts([account("acct-a")], "v0.43.0", T1);
      await repo.mergeAccount(account("acct-b", "none"), T2);
      expect((await repo.read())!.accounts).toEqual([account("acct-a"), account("acct-b", "none")]);
    });

    it("starts the list on a row that exists but has no accounts yet", async () => {
      const repo = makeReleaseCheckRepo(await makeTestDb());
      await repo.writeIndex(index(), T1);
      expect((await repo.read())!.accounts).toBeNull();
      await repo.mergeAccount(account("acct-a"), T2);
      const row = (await repo.read())!;
      expect(row.accounts).toEqual([account("acct-a")]);
      expect(row.index).toEqual(index());
    });

    it("reads and writes in ONE transaction, which is what lets DSQL see a concurrent writer", async () => {
      // Outside a transaction the read is not part of the write's commit, so a writer that lands
      // between the two is overwritten silently. Inside one, DSQL fails the later commit with
      // 40001 and withTx runs the callback again from a fresh read. PGlite has no such conflict,
      // so this pins the shape that makes it possible: one transaction here, none in the writers
      // that are a single statement.
      const db = await makeTestDb();
      const transaction = vi.spyOn(db, "transaction");
      const repo = makeReleaseCheckRepo(db);
      await repo.writeIndex(index(), T1);
      await repo.writeError("e", T1);
      await repo.writeAccounts([account("acct-a")], "v0.43.0", T1);
      expect(await repo.read()).not.toBeNull();
      expect(transaction).not.toHaveBeenCalled();
      await repo.mergeAccount(account("acct-b"), T2);
      expect(transaction).toHaveBeenCalledTimes(1);
    });

    it("opens its own transaction, so it refuses a transaction handle as the adapter would", async () => {
      const db = await makeTestDb();
      await expect(
        withTx(async (tx) => makeReleaseCheckRepo(tx).mergeAccount(account("acct-a"), T1), db),
      ).rejects.toThrow(/keeps transactions flat/);
    });

    it("touches only the accounts column", async () => {
      const repo = makeReleaseCheckRepo(await makeTestDb());
      await repo.writeIndex(index(), T1);
      await repo.writeAccounts([account("acct-a")], "v0.43.0", T1);
      await repo.mergeAccount(account("acct-b"), T2);
      const row = (await repo.read())!;
      expect(row.index).toEqual(index());
      expect(row.indexCheckedAt).toEqual(T1);
      expect(row.accountsReadBy).toBe("v0.43.0");
    });
  });

  describe("a stored value that is not the shape this build writes", () => {
    it("reads an unreadable index as null and keeps the other columns", async () => {
      const db = await makeTestDb();
      await db.insert(releaseCheck).values({
        id: "install",
        indexJson: { schema: 9 } as unknown as ReleaseIndex,
        lastError: "index:timeout",
      });
      const row = await makeReleaseCheckRepo(db).read();
      expect(row!.index).toBeNull();
      expect(row!.lastError).toBe("index:timeout");
    });

    it("reads an index whose lists are not arrays as null", async () => {
      const db = await makeTestDb();
      await db.insert(releaseCheck).values({
        id: "install",
        indexJson: { updatedAt: "2026-10-19T00:00:00Z", lines: {}, releases: [] } as unknown as ReleaseIndex,
      });
      expect((await makeReleaseCheckRepo(db).read())!.index).toBeNull();
    });

    it("reads accounts that are not a list as null", async () => {
      const db = await makeTestDb();
      await db.insert(releaseCheck).values({
        id: "install",
        accountsJson: { not: "a list" } as unknown as StoredAccountVersion[],
      });
      expect((await makeReleaseCheckRepo(db).read())!.accounts).toBeNull();
    });

    it("starts a fresh list on merge when the stored accounts are not a list", async () => {
      const db = await makeTestDb();
      await db.insert(releaseCheck).values({
        id: "install",
        accountsJson: { not: "a list" } as unknown as StoredAccountVersion[],
      });
      const repo = makeReleaseCheckRepo(db);
      await repo.mergeAccount(account("acct-a"), T1);
      expect((await repo.read())!.accounts).toEqual([account("acct-a")]);
    });
  });
});
