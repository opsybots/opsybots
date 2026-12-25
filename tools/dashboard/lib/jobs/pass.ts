// SPDX-License-Identifier: Apache-2.0
import { OPS_EVENTS } from "@/lib/observability/ops-event";

/**
 * One background pass: the independent jobs that used to share the /api/internal/sweep
 * request. They are INDEPENDENT JOBS THAT SHARE A TRIGGER, not steps of one transaction, so one
 * failing must never cancel the others (#183, where an unguarded runSweep throw silently skipped
 * the prunes and the entire report chain).
 *
 * Deliberately pure: no pg, no AWS SDK, no advisory locks, no `server-only`. Everything live
 * lives in pass-live.ts. That is what lets a Lambda handler replace the adapter later without
 * touching this file.
 */

/** A job either did its work, or stood down because another pass holds its lock. */
export type JobRunResult = { skipped: true } | { skipped: false; detail?: Record<string, unknown> };

export interface JobSpec {
  /** Stable identifier, also the value carried in the sweep_skipped marker's `job` field. */
  name: string;
  /**
   * The ops event emitted if `run` throws. REQUIRED, not optional: a job without a failure signal
   * fails invisibly, and an optional field here would let one ship that way.
   */
  failureEvent: string;
  run(): Promise<JobRunResult>;
}

export interface JobOutcome {
  name: string;
  status: "ok" | "skipped" | "failed";
  detail?: Record<string, unknown>;
  /** Error NAME only. The message can carry tenant or account detail and must not be recorded. */
  error?: string;
}

export interface JobsPassDeps {
  jobs: JobSpec[];
  logInfo(event: string, detail?: Record<string, unknown>): void;
  logError(event: string, detail?: Record<string, unknown>): void;
  /** Monotonic milliseconds. Injected so tests control the clock. */
  now(): number;
  /**
   * Wall-clock ceiling for the whole pass, checked BEFORE each job. Jobs past it are recorded as
   * skipped and never started. It bounds SCHEDULING, not a wedged call: a promise cannot be
   * cancelled, so the hard bound lives in the adapter. On Lambda (live) that is the watchdog race
   * plus the function timeout in scripts/lambda-jobs.ts; run locally it is the process watchdog
   * in scripts/run-jobs.ts, which can exit the process outright.
   */
  deadlineMs: number;
}

export interface JobsPassSummary {
  jobs: JobOutcome[];
  failures: number;
  skipped: number;
  durationMs: number;
  /** True when at least one job was not started because the deadline had passed. */
  deadlineHit: boolean;
}

function errorName(err: unknown): string {
  return err instanceof Error && err.name ? err.name : "unknown";
}

export async function runJobsPass(deps: JobsPassDeps): Promise<JobsPassSummary> {
  const startedAt = deps.now();
  const outcomes: JobOutcome[] = [];
  let deadlineHit = false;

  for (const job of deps.jobs) {
    if (deps.now() - startedAt >= deps.deadlineMs) {
      deadlineHit = true;
      outcomes.push({ name: job.name, status: "skipped" });
      // NO marker here, deliberately, and it is not an oversight.
      //
      // The obvious move is to emit sweep_skipped with reason "deadline". Do not: one sweep_skipped
      // marker means a lock-held skip, which is healthy on its own and is ONE marker per pass. A
      // deadline skip is one marker per REMAINING JOB, so two late passes in an hour would read as
      // a run of lock skips and send a responder hunting for a lock holder that does not exist.
      //
      // The deadline is a property of the PASS, not of each job it did not reach, so it is
      // reported once, on the completion marker below, as deadlineHit, which a metric filter can
      // pick out with { $.opsEvent = "jobs_pass_complete" && $.deadlineHit IS TRUE }. The per-job
      // consequence is still visible: these jobs are recorded as skipped in the summary.
      continue;
    }
    try {
      const result = await job.run();
      if (result.skipped) {
        outcomes.push({ name: job.name, status: "skipped" });
        // Same marker the route emitted, carrying the same `job` field, which tells a responder
        // which lock was held.
        deps.logInfo(OPS_EVENTS.sweepSkipped, { job: job.name });
      } else {
        outcomes.push({ name: job.name, status: "ok", detail: result.detail });
      }
    } catch (err) {
      outcomes.push({ name: job.name, status: "failed", error: errorName(err) });
      deps.logError(job.failureEvent, { error: errorName(err) });
    }
  }

  const failures = outcomes.filter((o) => o.status === "failed").length;
  const skipped = outcomes.filter((o) => o.status === "skipped").length;
  const summary: JobsPassSummary = {
    jobs: outcomes,
    failures,
    skipped,
    durationMs: deps.now() - startedAt,
    deadlineHit,
  };

  // Proof of life. Counts only: no tenant id, no account id, no email. Emitted even when a job
  // failed, because the pass DID run: suppressing it would make "one job broken" look identical
  // to "the pass never started" (#336).
  deps.logInfo(OPS_EVENTS.jobsPassComplete, {
    jobs: outcomes.length,
    failures,
    skipped,
    durationMs: summary.durationMs,
    deadlineHit,
  });

  return summary;
}
