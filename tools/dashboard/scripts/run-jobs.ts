// SPDX-License-Identifier: Apache-2.0
// Same first line as every other script in this directory. It exists so `pnpm jobs:run` behaves
// the same as `pnpm db:migrate` when run against a local database.
import "dotenv/config";
import { runJobsPass } from "../lib/jobs/pass";
import { liveJobsPassDeps } from "../lib/jobs/pass-live";
import { JOBS_WATCHDOG_MS } from "../lib/jobs/limits";
import { closePool } from "../lib/tenancy/db";
import { logOpsError, OPS_EVENTS } from "../lib/observability/ops-event";

/**
 * The process adapter for one background pass: how a pass is run locally (`pnpm jobs:run`). In
 * production the pass runs on Lambda through scripts/lambda-jobs.ts. lib/jobs/pass.ts is shared.
 *
 * The WATCHDOG is the hard bound the in-pass deadline cannot provide. A promise cannot be
 * cancelled, so a job wedged on a socket would otherwise run forever. The job lease TTL (lib/tenancy/job-lock.ts) is derived from this bound, so
 * no pass can outlive its lease. Generous relative to the in-pass deadline so it only ever catches
 * a genuine hang.
 */
const WATCHDOG_MS = JOBS_WATCHDOG_MS;

/**
 * Milliseconds given to the log pipe before a FORCED exit, and it is not padding.
 *
 * Node's stdout and stderr are ASYNCHRONOUS when they are pipes (`| tee`, a CI log, a wrapper
 * script capturing the output), and `process.exit` abandons buffered writes. So a marker emitted
 * immediately before `process.exit` can simply never reach the pipe. That would be worst on the two
 * paths below, whose whole purpose is to emit a failure marker: losing it turns "the pass failed"
 * into a run that printed nothing to say so. (This script is local-only now; the scheduled pass runs
 * on the jobs Lambda, scripts/lambda-jobs.ts.)
 *
 * The normal path avoids this entirely by setting `process.exitCode` and letting Node exit on its
 * own, which flushes. Only the two forced exits need this delay, and on both of them the event
 * loop is alive by definition (that is why they are forcing), so a plain timer will fire.
 */
const FLUSH_MS = 250;

function exitAfterFlush(code: number): void {
  setTimeout(() => process.exit(code), FLUSH_MS);
}

async function main(): Promise<number> {
  const watchdog = setTimeout(() => {
    logOpsError(OPS_EVENTS.jobsPassFailure, { reason: "watchdog", afterMs: WATCHDOG_MS });
    exitAfterFlush(1);
  }, WATCHDOG_MS);
  // Do not let the timer itself hold the event loop open once the pass finishes. An unref'd timer
  // still FIRES while the loop is alive, which is the only case the watchdog is for.
  watchdog.unref();

  try {
    const summary = await runJobsPass(liveJobsPassDeps(new Date()));
    console.log(JSON.stringify({ jobsPass: summary }));
    // A failed job has already emitted its own failure marker. A non-zero exit surfaces it on the
    // process's exit code too, which is what a human or a wrapper script reads.
    return summary.failures > 0 ? 1 : 0;
  } finally {
    clearTimeout(watchdog);
    await closePool().catch((e) => console.error("closePool failed:", e));
  }
}

main()
  .then((code) => {
    // NOT process.exit(code). Everything this process was holding open is closed by now (the pool
    // in the finally above, the watchdog unref'd), so Node exits on its own and flushes the log
    // pipe on the way out. Forcing it here would risk truncating the jobs_pass_complete marker when
    // the output is piped, and a local run missing its completion marker reads as "never finished".
    process.exitCode = code;
  })
  .catch((err) => {
    logOpsError(OPS_EVENTS.jobsPassFailure, {
      reason: "threw",
      error: err instanceof Error ? err.name : "unknown",
    });
    console.error(err);
    exitAfterFlush(1);
  });
