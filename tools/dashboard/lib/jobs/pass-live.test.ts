// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { OPS_EVENTS } from "@/lib/observability/ops-event";

const end = vi.fn(async () => {});
// A plain function expression, not an arrow: vitest 4 preserves the implementation's own
// constructibility, so `vi.fn(arrow)` is not new-able and db.ts does `new Pool(...)`.
// `on` because db.ts attaches the pool's 'error' listener to every pool it opens (serverless Phase 3).
vi.mock("pg", () => ({ Pool: vi.fn(function () { return { end, on: vi.fn() }; }) }));
vi.mock("drizzle-orm/node-postgres", () => ({ drizzle: vi.fn(() => ({})) }));

// liveJobsPassDeps only BUILDS the job list here; no job's run() is ever called. Every module it
// wires is replaced at the boundary, so building the list touches no database, AWS client or job
// lock. The two things it reads at build time stay real: OPS_EVENTS (each job's failureEvent) and
// JOBS_PASS_DEADLINE_MS (./limits, a leaf with no imports).
vi.mock("@/lib/onboarding/sweep", () => ({ runSweep: vi.fn() }));
vi.mock("@/lib/onboarding/sweep-live", () => ({ liveSweepDeps: {} }));
vi.mock("@/lib/brief-prewarm", () => ({ prewarmReports: vi.fn(), livePrewarmDeps: {} }));
vi.mock("@/lib/reports/deliver", () => ({ deliverReports: vi.fn(), liveDeliverDeps: {} }));
vi.mock("@/lib/reports/deliver-slack", () => ({
  deliverSlackReports: vi.fn(),
  liveDeliverSlackDeps: {},
}));
vi.mock("@/lib/auth/signin-prune", () => ({ pruneAuthAttempts: vi.fn() }));
vi.mock("@/lib/auth/signin-prune-live", () => ({ liveAuthPruneDeps: vi.fn() }));
vi.mock("@/lib/audit/prune", () => ({ pruneAuditEvents: vi.fn() }));
vi.mock("@/lib/audit/prune-live", () => ({ liveAuditPruneDeps: vi.fn() }));
// The update check job's own logic is pure and tested in lib/update-check/job.test.ts; its live wiring is
// replaced here so building the job list opens no database and no AWS client.
vi.mock("@/lib/update-check/live", () => ({ liveUpdateCheckJobDeps: vi.fn(), runUpdateCheckNow: vi.fn() }));
vi.mock("@/lib/tenancy/job-lock", () => ({
  withJobLock: vi.fn(),
  JOB_LOCKS: { sweep: "sweep", reportPrewarm: "report-prewarm" },
  LOCK_BUSY: Symbol("lock-busy"),
}));

import { getDb, closePool } from "@/lib/tenancy/db";
import { liveUpdateCheckJobDeps } from "@/lib/update-check/live";
import { prewarmReports, livePrewarmDeps } from "@/lib/brief-prewarm";
import { deliverReports } from "@/lib/reports/deliver";
import { deliverSlackReports, liveDeliverSlackDeps } from "@/lib/reports/deliver-slack";
import { withJobLock } from "@/lib/tenancy/job-lock";
import { PREWARM_STOP_MS } from "./limits";
import type { UpdateCheckJobDeps } from "@/lib/update-check/job";
import { liveJobsPassDeps } from "./pass-live";

describe("closePool", () => {
  it("ends the SHARED pool and clears the singleton", async () => {
    // A one-shot process that does not close this pool finishes its work and then holds the
    // event loop open, so the script hangs at its last line until someone kills it. db.ts
    // exported no way to do it.
    process.env.DATABASE_URL = "postgres://x/y";
    getDb();
    await closePool();
    expect(end).toHaveBeenCalledTimes(1);
  });

  it("is safe to call when no pool was ever created", async () => {
    await expect(closePool()).resolves.toBeUndefined();
  });
});

describe("liveJobsPassDeps", () => {
  it("runs the five jobs, the sweep first and the report chain last", () => {
    expect(liveJobsPassDeps(new Date()).jobs.map((j) => j.name)).toEqual([
      "sweep",
      "update_check",
      "auth_attempts_prune",
      "audit_prune",
      "report_prewarm",
    ]);
  });

  it("gives each job its own failure event, so a filter on one matches that job alone", () => {
    expect(liveJobsPassDeps(new Date()).jobs.map((j) => j.failureEvent)).toEqual([
      OPS_EVENTS.sweepFailure,
      OPS_EVENTS.updateCheckFailure,
      OPS_EVENTS.authAttemptsPruneFailure,
      OPS_EVENTS.auditPruneFailure,
      OPS_EVENTS.reportChainFailure,
    ]);
  });

  it("runs the update check job over the live wiring, and stands down while its marker is active", async () => {
    const wiring = {
      version: "v0.43.0",
      leaseActive: vi.fn(async () => true),
      accountsReadBy: vi.fn(async () => "v0.43.0"),
      storedAccountIds: vi.fn(async () => ["123456789012"]),
      connectedAccountIds: vi.fn(async () => ["123456789012"]),
      run: vi.fn(),
    } as unknown as UpdateCheckJobDeps;
    vi.mocked(liveUpdateCheckJobDeps).mockReturnValue(wiring);

    const job = liveJobsPassDeps(new Date()).jobs.find((j) => j.name === "update_check")!;
    expect(await job.run()).toEqual({ skipped: true });
    expect(wiring.run).not.toHaveBeenCalled();
  });

  it("stops the report prewarm PREWARM_STOP_MS after the pass started, and reports what it deferred", async () => {
    // The stop is measured from the start of the PASS, not of the prewarm: the jobs before it take
    // longer as the fleet grows, and a stop measured from the prewarm would let a late start run
    // the pass into the watchdog.
    vi.mocked(withJobLock).mockImplementation(async (_key, fn) => fn());
    vi.mocked(prewarmReports).mockResolvedValue({ warmed: 3, deferred: 2, deadlineHit: true });
    vi.mocked(deliverReports).mockResolvedValue({ sent: 1, skipped: 4 });
    vi.mocked(deliverSlackReports).mockResolvedValue({ sent: 6, skipped: 5, failed: 7 });
    const passStart = new Date("2026-11-16T00:00:00Z");
    const job = liveJobsPassDeps(passStart).jobs.find((j) => j.name === "report_prewarm")!;
    const result = await job.run();
    expect(prewarmReports).toHaveBeenCalledWith(livePrewarmDeps, {
      stopAt: passStart.getTime() + PREWARM_STOP_MS,
    });
    expect(result).toEqual({
      skipped: false,
      detail: expect.objectContaining({
        warmed: 3,
        deferred: 2,
        prewarmStopped: true,
        slackSent: 6,
        slackSkipped: 5,
        slackFailed: 7,
      }),
    });
    // Its own clock is a function, so nothing is overridden here.
    expect(vi.mocked(deliverSlackReports).mock.calls[0]![0]).toBe(liveDeliverSlackDeps);
  });
});
