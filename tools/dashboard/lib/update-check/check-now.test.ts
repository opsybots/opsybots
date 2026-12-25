// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { eq, sql } from "drizzle-orm";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { jobLeases } from "@/lib/tenancy/schema";
import { claimLease } from "@/lib/tenancy/job-lock";
import { UPDATE_CHECK_LEASE_KEY, CHECK_NOW_LEASE_KEY, CHECK_NOW_MIN_INTERVAL_MS } from "./cadence";
import type { UpdateCheckOutcome } from "./client";
import { CHECKED_RECENTLY, COULDNT_CHECK, checkNow } from "./check-now";

const OUTCOME: UpdateCheckOutcome = { index: "ok", error: null };

describe("checkNow (check-in and updates spec 4.3, Check now's once-a-minute limit)", () => {
  it("pins the two refusals' words", () => {
    expect(CHECKED_RECENTLY).toBe("Checked less than a minute ago. Try again in a minute.");
    expect(COULDNT_CHECK).toBe("Couldn't check right now. Try again in a minute.");
  });

  it("runs the check once when the claim succeeds, and resolves with its outcome", async () => {
    const run = vi.fn(async () => OUTCOME);
    expect(await checkNow({ claim: async () => true, run })).toEqual({ ok: true, outcome: OUTCOME });
    expect(run).toHaveBeenCalledTimes(1);
  });

  it("does not run the check, and says so, when a check ran less than a minute ago", async () => {
    const run = vi.fn(async () => OUTCOME);
    expect(await checkNow({ claim: async () => false, run })).toEqual({ ok: false, message: CHECKED_RECENTLY });
    expect(run).not.toHaveBeenCalled();
  });

  it("resolves with a retry message, and reports the error, when the check rejects (the database is unavailable)", async () => {
    const boom = new Error("database unavailable");
    const onError = vi.fn();
    const out = await checkNow({
      claim: async () => true,
      run: async () => {
        throw boom;
      },
      onError,
    });
    expect(out).toEqual({ ok: false, message: COULDNT_CHECK });
    expect(onError).toHaveBeenCalledExactlyOnceWith(boom);
  });

  it("resolves with the same retry message, and runs nothing, when the claim itself rejects", async () => {
    const boom = new Error("database unavailable");
    const run = vi.fn(async () => OUTCOME);
    const onError = vi.fn();
    const out = await checkNow({
      claim: async () => {
        throw boom;
      },
      run,
      onError,
    });
    expect(out).toEqual({ ok: false, message: COULDNT_CHECK });
    expect(run).not.toHaveBeenCalled();
    expect(onError).toHaveBeenCalledExactlyOnceWith(boom);
  });

  it("works without an error reporter", async () => {
    const out = await checkNow({
      claim: async () => true,
      run: async () => {
        throw new Error("x");
      },
    });
    expect(out).toEqual({ ok: false, message: COULDNT_CHECK });
  });
});

describe("checkNow with a real lease", () => {
  const claim = (db: Awaited<ReturnType<typeof makeTestDb>>) => async () =>
    (await claimLease(db, CHECK_NOW_LEASE_KEY, CHECK_NOW_MIN_INTERVAL_MS)) !== null;

  it("runs the check once when two clicks arrive together; the second is told it was checked a moment ago", async () => {
    const db = await makeTestDb();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    // The first run is still in flight when the second click lands, which is the case that matters.
    const run = vi.fn(async () => {
      await gate;
      return OUTCOME;
    });
    const first = checkNow({ claim: claim(db), run });
    const second = checkNow({ claim: claim(db), run });
    // Whichever claimed holds `run` open, so the only call that can finish now is the refused one.
    expect(await Promise.race([first, second])).toEqual({ ok: false, message: CHECKED_RECENTLY });
    release();
    const results = await Promise.all([first, second]);
    expect(results.filter((r) => r.ok)).toEqual([{ ok: true, outcome: OUTCOME }]);
    expect(results.filter((r) => !r.ok)).toEqual([{ ok: false, message: CHECKED_RECENTLY }]);
    expect(run).toHaveBeenCalledTimes(1);
  });

  it("refuses a click that follows a finished check inside the minute, and allows one once the minute has passed", async () => {
    const db = await makeTestDb();
    const run = vi.fn(async () => OUTCOME);
    expect((await checkNow({ claim: claim(db), run })).ok).toBe(true);
    expect(await checkNow({ claim: claim(db), run })).toEqual({ ok: false, message: CHECKED_RECENTLY });
    expect(run).toHaveBeenCalledTimes(1);

    await db
      .update(jobLeases)
      .set({ expiresAt: sql`now() - interval '1 second'` })
      .where(eq(jobLeases.name, CHECK_NOW_LEASE_KEY));
    expect((await checkNow({ claim: claim(db), run })).ok).toBe(true);
    expect(run).toHaveBeenCalledTimes(2);
  });

  it("is not held off by the daily marker, and leaves it alone", async () => {
    const db = await makeTestDb();
    const run = vi.fn(async () => OUTCOME);
    // A daily check that just ran holds its own marker; a click still goes through, on its own key.
    expect(await claimLease(db, UPDATE_CHECK_LEASE_KEY, 3_600_000)).not.toBeNull();
    expect((await checkNow({ claim: claim(db), run })).ok).toBe(true);
    const rows = await db.select().from(jobLeases);
    expect(rows.map((r) => r.name).sort()).toEqual([UPDATE_CHECK_LEASE_KEY, CHECK_NOW_LEASE_KEY].sort());
  });
});
