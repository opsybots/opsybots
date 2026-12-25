// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { eq, sql } from "drizzle-orm";
import {
  withJobLock,
  leaseLock,
  claimLease,
  releaseLease,
  leaseHeld,
  LOCK_BUSY,
  JOB_LOCKS,
  JOB_LEASE_TTL_MS,
  type JobLockDeps,
} from "./job-lock";
import { makeTestDb } from "./test/db";
import { jobLeases } from "./schema";
import { JOBS_WATCHDOG_MS, JOBS_LAMBDA_TIMEOUT_MS } from "@/lib/jobs/limits";
import type { TenancyDb } from "./db";

/** An in-memory stand-in for the lease table, for the orchestration tests. */
function fakeLockSpace() {
  const held = new Set<string>();
  const deps = (): JobLockDeps => ({
    tryLock: async (key) => {
      if (held.has(key)) return false;
      held.add(key);
      return true;
    },
    release: async (key) => {
      held.delete(key);
    },
  });
  return { held, deps };
}

describe("withJobLock", () => {
  it("runs the callback and releases when the lock is free", async () => {
    const { held, deps } = fakeLockSpace();
    const fn = vi.fn(async () => "done");
    const out = await withJobLock(JOB_LOCKS.sweep, fn, deps());
    expect(out).toBe("done");
    expect(fn).toHaveBeenCalledOnce();
    expect(held.size).toBe(0);
  });

  it("returns LOCK_BUSY WITHOUT running the callback when another holder has it", async () => {
    const { deps } = fakeLockSpace();
    const shared = deps();
    const fn = vi.fn(async () => "done");

    // Hold the lock, then attempt a second pass while the first is still running: the 10-minute
    // tick arriving while a slow pass is still in flight.
    let release!: () => void;
    const firstDone = new Promise<void>((r) => (release = r));
    const first = withJobLock(JOB_LOCKS.sweep, () => firstDone, shared);
    await Promise.resolve();

    expect(await withJobLock(JOB_LOCKS.sweep, fn, shared)).toBe(LOCK_BUSY);
    expect(fn).not.toHaveBeenCalled();

    release();
    await first;
    expect(await withJobLock(JOB_LOCKS.sweep, fn, shared)).toBe("done");
  });

  it("does not let one job's lock block the other's", async () => {
    // The reconcile pass is deadline-bounded; the report chain is not. Sharing a key would let a
    // slow report chain stand down account reconciliation, which is the opposite of the point.
    const { deps } = fakeLockSpace();
    const shared = deps();
    let release!: () => void;
    const slow = new Promise<void>((r) => (release = r));
    const chain = withJobLock(JOB_LOCKS.reportPrewarm, () => slow, shared);
    await Promise.resolve();

    expect(await withJobLock(JOB_LOCKS.sweep, async () => "swept", shared)).toBe("swept");

    release();
    await chain;
  });

  it("releases the lock when the callback THROWS, and propagates the error", async () => {
    const { held, deps } = fakeLockSpace();
    const shared = deps();
    await expect(
      withJobLock(JOB_LOCKS.sweep, async () => {
        throw new Error("boom");
      }, shared),
    ).rejects.toThrow("boom");
    expect(held.size).toBe(0);
    expect(await withJobLock(JOB_LOCKS.sweep, async () => "ok", shared)).toBe("ok");
  });

  it("surfaces the callback's error, not the release error, when both fail", async () => {
    const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const deps: JobLockDeps = {
      tryLock: async () => true,
      release: async () => {
        throw new Error("release exploded");
      },
    };
    await expect(
      withJobLock(JOB_LOCKS.sweep, async () => {
        throw new Error("the real failure");
      }, deps),
    ).rejects.toThrow("the real failure");
    consoleErrorSpy.mockRestore();
  });

  it("gives each job a distinct key", () => {
    expect(JOB_LOCKS.sweep).not.toBe(JOB_LOCKS.reportPrewarm);
  });
});

describe("leaseLock", () => {
  async function holderOf(db: TenancyDb, name: string): Promise<string | undefined> {
    const rows = await db.select().from(jobLeases).where(eq(jobLeases.name, name));
    return rows[0]?.holder;
  }

  async function expire(db: TenancyDb, name: string): Promise<void> {
    await db
      .update(jobLeases)
      .set({ expiresAt: new Date(Date.now() - 60_000) })
      .where(eq(jobLeases.name, name));
  }

  it("grants a free lease and records one row", async () => {
    const db = await makeTestDb();
    expect(await leaseLock(db).tryLock(JOB_LOCKS.sweep)).toBe(true);
    const rows = await db.select().from(jobLeases);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.name).toBe("sweep");
  });

  it("refuses a second holder while the lease is unexpired", async () => {
    const db = await makeTestDb();
    expect(await leaseLock(db).tryLock(JOB_LOCKS.sweep)).toBe(true);
    expect(await leaseLock(db).tryLock(JOB_LOCKS.sweep)).toBe(false);
  });

  it("hands an expired lease to a new holder", async () => {
    // A pass killed without releasing (watchdog or Lambda timeout) must not wedge the job, which is
    // the #336 failure mode. Expiry is what clears it.
    const db = await makeTestDb();
    expect(await leaseLock(db).tryLock(JOB_LOCKS.sweep)).toBe(true);
    const first = await holderOf(db, "sweep");
    await expire(db, "sweep");

    expect(await leaseLock(db).tryLock(JOB_LOCKS.sweep)).toBe(true);
    expect(await holderOf(db, "sweep")).not.toBe(first);
  });

  it("lets only the holder release", async () => {
    const db = await makeTestDb();
    const holder = leaseLock(db);
    expect(await holder.tryLock(JOB_LOCKS.sweep)).toBe(true);

    await leaseLock(db).release(JOB_LOCKS.sweep); // never claimed it
    expect(await db.select().from(jobLeases)).toHaveLength(1);

    await holder.release(JOB_LOCKS.sweep);
    expect(await db.select().from(jobLeases)).toHaveLength(0);
  });

  it("does not let a holder whose lease was taken over delete the new holder's row", async () => {
    const db = await makeTestDb();
    const stale = leaseLock(db);
    expect(await stale.tryLock(JOB_LOCKS.sweep)).toBe(true);
    await expire(db, "sweep");
    const fresh = leaseLock(db);
    expect(await fresh.tryLock(JOB_LOCKS.sweep)).toBe(true);
    const freshHolder = await holderOf(db, "sweep");

    await stale.release(JOB_LOCKS.sweep);
    expect(await holderOf(db, "sweep")).toBe(freshHolder);
  });

  it("keys leases independently", async () => {
    const db = await makeTestDb();
    const lock = leaseLock(db);
    expect(await lock.tryLock(JOB_LOCKS.reportPrewarm)).toBe(true);
    expect(await lock.tryLock(JOB_LOCKS.sweep)).toBe(true);
  });

  it("sets the lease duration from JOB_LEASE_TTL_MS on the database clock", async () => {
    const db = await makeTestDb();
    expect(await leaseLock(db).tryLock(JOB_LOCKS.sweep)).toBe(true);
    const { rows } = await db.execute<{ seconds: number }>(
      sql`select extract(epoch from (expires_at - acquired_at))::int as seconds from job_leases where name = 'sweep'`,
    );
    expect(Number(rows[0]!.seconds)).toBe(Math.ceil(JOB_LEASE_TTL_MS / 1000));
  });

  it("treats a serialization failure (SQLSTATE 40001) as busy and rethrows anything else", async () => {
    // Aurora DSQL resolves two concurrent claims with optimistic concurrency: the loser fails at
    // commit with 40001. That is contention, not an error. Drizzle may wrap the driver error.
    const failingDb = (err: unknown) =>
      ({ execute: async () => { throw err; } }) as unknown as TenancyDb;
    const conflict = Object.assign(new Error("could not serialize access"), { code: "40001" });
    const wrapped = Object.assign(new Error("Failed query"), { cause: conflict });

    expect(await leaseLock(failingDb(conflict)).tryLock(JOB_LOCKS.sweep)).toBe(false);
    expect(await leaseLock(failingDb(wrapped)).tryLock(JOB_LOCKS.sweep)).toBe(false);
    await expect(
      leaseLock(failingDb(new Error("connection refused"))).tryLock(JOB_LOCKS.sweep),
    ).rejects.toThrow("connection refused");
  });

  it("keeps the lease longer than the watchdog, so no live pass can lose it", () => {
    expect(JOB_LEASE_TTL_MS).toBeGreaterThan(JOBS_WATCHDOG_MS);
  });

  it("holds the lease at least as long as Lambda's backstop could keep a pass alive", () => {
    // A pass killed by Lambda's timeout cannot release its lease. If the lease expired FIRST, a
    // second pass could start while the killed one was still inside its final moments.
    expect(JOB_LEASE_TTL_MS).toBeGreaterThanOrEqual(JOBS_LAMBDA_TIMEOUT_MS);
  });
});

describe("claimLease / releaseLease (a lease released by a different process)", () => {
  // The brief Regenerate claims in the web tier and releases in the jobs Lambda, which receives
  // the token in its payload. These pin the two halves of that contract.
  const KEY = "brief-regen:5f0c2b1e-7a41-4c3b-9d0e-1f2a3b4c5d6e:111122223333";

  it("returns a UUID holder token for a free lease, and null while it is held", async () => {
    const db = await makeTestDb();
    const token = await claimLease(db, KEY, 60_000);
    expect(token).toMatch(/^[0-9a-f-]{36}$/);
    expect(await claimLease(db, KEY, 60_000)).toBeNull();
  });

  it("releases only with the token that claimed it", async () => {
    const db = await makeTestDb();
    const token = (await claimLease(db, KEY, 60_000))!;
    await releaseLease(db, KEY, "00000000-0000-4000-8000-000000000000");
    expect(await db.select().from(jobLeases)).toHaveLength(1);
    await releaseLease(db, KEY, token);
    expect(await db.select().from(jobLeases)).toHaveLength(0);
  });

  it("a stale token cannot delete a newer claim made after expiry", async () => {
    const db = await makeTestDb();
    const stale = (await claimLease(db, KEY, 60_000))!;
    await db
      .update(jobLeases)
      .set({ expiresAt: new Date(Date.now() - 60_000) })
      .where(eq(jobLeases.name, KEY));
    const fresh = (await claimLease(db, KEY, 60_000))!;
    expect(fresh).not.toBe(stale);
    await releaseLease(db, KEY, stale);
    const rows = await db.select().from(jobLeases);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.holder).toBe(fresh);
  });

  it("sets the lease duration from the ttl it is given, on the database clock", async () => {
    const db = await makeTestDb();
    await claimLease(db, KEY, 90_000);
    const { rows } = await db.execute<{ seconds: number }>(
      sql`select extract(epoch from (expires_at - acquired_at))::int as seconds from job_leases where name = ${KEY}`,
    );
    expect(Number(rows[0]!.seconds)).toBe(90);
  });

  it("treats a serialization failure as busy (null) and rethrows anything else", async () => {
    const failingDb = (err: unknown) =>
      ({ execute: async () => { throw err; } }) as unknown as TenancyDb;
    const conflict = Object.assign(new Error("could not serialize access"), { code: "40001" });
    expect(await claimLease(failingDb(conflict), KEY, 60_000)).toBeNull();
    await expect(claimLease(failingDb(new Error("connection refused")), KEY, 60_000)).rejects.toThrow(
      "connection refused",
    );
  });
});

// #656: the Regenerate poll reads this to learn that the jobs Lambda's run is over, which it
// signals by releasing the lease on every exit.
describe("leaseHeld", () => {
  const KEY = "brief-regen:t:a";

  it("is false when nobody has claimed the key", async () => {
    const db = await makeTestDb();
    expect(await leaseHeld(db, KEY)).toBe(false);
  });

  it("is true while a claim is unexpired, and false once its holder releases it", async () => {
    const db = await makeTestDb();
    const holder = (await claimLease(db, KEY, 60_000))!;
    expect(await leaseHeld(db, KEY)).toBe(true);
    await releaseLease(db, KEY, holder);
    expect(await leaseHeld(db, KEY)).toBe(false);
  });

  it("is false once the claim has expired, though its row is still there", async () => {
    const db = await makeTestDb();
    await claimLease(db, KEY, 60_000);
    await db
      .update(jobLeases)
      .set({ expiresAt: new Date(Date.now() - 60_000) })
      .where(eq(jobLeases.name, KEY));
    expect(await db.select().from(jobLeases)).toHaveLength(1);
    expect(await leaseHeld(db, KEY)).toBe(false);
  });

  it("reads only its own key", async () => {
    const db = await makeTestDb();
    await claimLease(db, "brief-regen:t:other", 60_000);
    expect(await leaseHeld(db, KEY)).toBe(false);
  });
});
