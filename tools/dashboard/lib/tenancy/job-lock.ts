// SPDX-License-Identifier: Apache-2.0
import "server-only";

/**
 * Cross-process "only one of these at a time" for the background jobs pass, built on a lease row
 * in `job_leases` (serverless roadmap Phase 0; it replaced a Postgres advisory lock, which Aurora
 * DSQL does not support).
 *
 * WHY A LOCK AT ALL. The pass runs every 10 minutes as a scheduled task, and a pass can take longer
 * than the cadence, so two can overlap.
 *
 * WHAT IT DOES NOT PROTECT. Overlapping sweeps do not corrupt anything: activate/disable/remove
 * are idempotent UPDATEs and a DELETE, schedule reconcile issues idempotent EventBridge puts,
 * report delivery is guarded by the `report_deliveries` unique index, and a manual brief
 * regeneration is guarded per account by its own brief-regen lease. This is a SPEND AND STABILITY
 * guard, not a mutex for consistency. Do not add work here on the assumption it makes the sweep
 * serialisable, and do not remove it on the observation that nothing breaks without it.
 *
 * WHY A LEASE, AND WHY ITS DURATION IS CHOOSABLE. A lease needs an expiry longer than the longest
 * legitimate pass and short enough to be an acceptable outage. That used to be the argument
 * against one. It no longer is: every pass runs behind a watchdog that fires at JOBS_WATCHDOG_MS
 * (scripts/run-jobs.ts's process adapter kills the wedged process outright; scripts/lambda-jobs.ts's
 * Lambda adapter cannot kill anything and races the pass against a timer instead, its own header
 * comment says what that does and does not guarantee), so no legitimate holder outlives
 * JOB_LEASE_TTL_MS, and a holder that never released costs at most one skipped pass before the
 * lease expires. That is strictly better than the advisory lock's failure mode, where a callback
 * that never settled held the lock for the life of the process and the job silently never ran
 * again (#336).
 *
 * HOW A CLAIM WORKS. One statement, the database clock on both sides, a fresh holder id per claim.
 * On RDS a concurrent claimant waits on the conflicting row and its WHERE then fails. On DSQL the
 * losing transaction fails at commit with SQLSTATE 40001, which claimLease reports as busy
 * (leaseLock's tryLock calls it).
 */
import { sql } from "drizzle-orm";
import { getDb, type TenancyDb } from "./db";
import { JOBS_WATCHDOG_MS } from "@/lib/jobs/limits";

/**
 * Lease names. Stable, because a rename would let an old holder's row and a new holder's row
 * coexist for one TTL.
 *
 * Two names, not one, because the pass runs independent jobs on one trigger and they have very
 * different durations. The reconcile pass is deadline-bounded; the report prewarm and delivery
 * chain is unbounded and can run for minutes. Sharing a name would let the slow job block the fast
 * one, so a fleet big enough to make prewarm slow would stop reconciling account status altogether.
 *
 * Two FAMILIES of names are dynamic and live outside this map. `brief-regen:<tenant>:<account>`
 * (lib/brief-regen-request.ts) is one row per account, claimed by the web tier with claimLease and
 * released by the jobs Lambda with releaseLease. `slack-test:<channel>` spaces a Slack channel's test
 * messages: the web tier claims it and never releases it, so it expires.
 *
 * A third lock, advisory key 831_003, served a notice-email job until #336 moved it onto a
 * conditional UPDATE of its own latch instead; that job has since been deleted and the key is
 * retired. Prefer a lock only for jobs where overlap wastes work or money; when overlap would
 * cause an incorrect side effect, make the side effect itself conditional rather than reaching for
 * a lock.
 */
export const JOB_LOCKS = {
  /** runSweep: the connected-account probe/reconcile pass. */
  sweep: "sweep",
  /** prewarmReports then deliverReports/deliverSlackReports. */
  reportPrewarm: "report-prewarm",
} as const;

/** Returned instead of the callback's value when another holder has the lock. */
export const LOCK_BUSY = Symbol("lock-busy");

/** A killed pass stops holding its lease one minute after the watchdog would have killed it. */
export const JOB_LEASE_TTL_MS = JOBS_WATCHDOG_MS + 60_000;

export interface JobLockDeps {
  /** Take the lock if free. Returns whether it was acquired. */
  tryLock(key: string): Promise<boolean>;
  /** Release it if this caller holds it. */
  release(key: string): Promise<void>;
}

/**
 * Run `fn` while holding `key`, or return LOCK_BUSY without running it.
 *
 * `fn`'s own rejection propagates, but the lock is released first. LOCK_BUSY is a healthy skip,
 * not an error: callers branch on it explicitly and report it as a skipped job.
 */
export async function withJobLock<T>(
  key: string,
  fn: () => Promise<T>,
  deps: JobLockDeps = liveLeaseLock(),
): Promise<T | typeof LOCK_BUSY> {
  if (!(await deps.tryLock(key))) return LOCK_BUSY;
  try {
    return await fn();
  } finally {
    // A failure to release is not recoverable here and must not mask fn's own error. The lease
    // expires on its own, so an unreleased lease costs at most one skipped pass.
    await deps.release(key).catch((err) => {
      console.error("[job-lock] release failed", err);
    });
  }
}

/** SQLSTATE for a serialization failure: Aurora DSQL's optimistic-concurrency conflict at commit. */
const SERIALIZATION_FAILURE = "40001";

function isSerializationFailure(err: unknown): boolean {
  // node-postgres puts SQLSTATE on `code`; drizzle wraps the driver error and keeps it as `cause`.
  const e = err as { code?: unknown; cause?: { code?: unknown } } | null;
  return e?.code === SERIALIZATION_FAILURE || e?.cause?.code === SERIALIZATION_FAILURE;
}

/**
 * Claim `key` for `ttlMs` and return this claim's holder token, or null when an unexpired holder
 * already has it (or DSQL resolved a concurrent claim against us, SQLSTATE 40001).
 *
 * For a lease RELEASED BY A DIFFERENT PROCESS than the one that claimed it: the weekly report's
 * Regenerate is claimed by the web tier and released by the jobs Lambda, which receives the token
 * in its payload (the reports read-only and Regenerate spec, 4.2).
 * leaseLock below is built on this and keeps its token in memory instead.
 */
export async function claimLease(db: TenancyDb, key: string, ttlMs: number): Promise<string | null> {
  const ttlSeconds = Math.ceil(ttlMs / 1000);
  const holder = crypto.randomUUID();
  try {
    const { rows } = await db.execute<{ holder: string }>(sql`
      insert into job_leases (name, holder, acquired_at, expires_at)
      values (${key}, ${holder}, now(), now() + (${ttlSeconds}::integer * interval '1 second'))
      on conflict (name) do update
        set holder = excluded.holder,
            acquired_at = excluded.acquired_at,
            expires_at = excluded.expires_at
        where job_leases.expires_at <= now()
      returning holder`);
    return rows[0]?.holder === holder ? holder : null;
  } catch (err) {
    if (isSerializationFailure(err)) return null;
    throw err;
  }
}

/**
 * Release `key` only if `holder` still holds it, so a token whose lease expired and was re-claimed
 * can never delete the newer holder's row. `holder` must be a UUID (the column is `uuid`).
 */
export async function releaseLease(db: TenancyDb, key: string, holder: string): Promise<void> {
  await db.execute(sql`delete from job_leases where name = ${key} and holder = ${holder}`);
}

/**
 * Is an unexpired claim held under `key`? The database clock decides, as it does for claimLease.
 *
 * The Regenerate poll reads it (#656): the jobs Lambda releases its lease on every exit, so a key
 * with no live claim means that run is over, whether or not it wrote a report.
 */
export async function leaseHeld(db: TenancyDb, key: string): Promise<boolean> {
  const { rows } = await db.execute<{ held: number }>(sql`
    select 1 as held from job_leases where name = ${key} and expires_at > now()`);
  return rows.length > 0;
}

/** Lease locking against `job_leases` on the given database. */
export function leaseLock(db: TenancyDb, ttlMs: number = JOB_LEASE_TTL_MS): JobLockDeps {
  const holders = new Map<string, string>();
  return {
    async tryLock(key) {
      const holder = await claimLease(db, key, ttlMs);
      if (!holder) return false;
      holders.set(key, holder);
      return true;
    },
    async release(key) {
      const holder = holders.get(key);
      holders.delete(key);
      if (!holder) return;
      await releaseLease(db, key, holder);
    },
  };
}

/** Lease locking against the shared application database. */
export function liveLeaseLock(): JobLockDeps {
  return leaseLock(getDb());
}
