// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { runSweep } from "@/lib/onboarding/sweep";
import { liveSweepDeps } from "@/lib/onboarding/sweep-live";
import { prewarmReports, livePrewarmDeps } from "@/lib/brief-prewarm";
import { deliverReports, liveDeliverDeps } from "@/lib/reports/deliver";
import { deliverSlackReports, liveDeliverSlackDeps } from "@/lib/reports/deliver-slack";
import { updateCheckJob } from "@/lib/update-check/job";
import { liveUpdateCheckJobDeps } from "@/lib/update-check/live";
import { pruneAuthAttempts } from "@/lib/auth/signin-prune";
import { liveAuthPruneDeps } from "@/lib/auth/signin-prune-live";
import { pruneAuditEvents } from "@/lib/audit/prune";
import { liveAuditPruneDeps } from "@/lib/audit/prune-live";
import { logOpsInfo, logOpsError, OPS_EVENTS } from "@/lib/observability/ops-event";
import { withJobLock, JOB_LOCKS, LOCK_BUSY } from "@/lib/tenancy/job-lock";
import type { JobSpec, JobsPassDeps } from "./pass";
import { JOBS_PASS_DEADLINE_MS, PREWARM_STOP_MS } from "./limits";

/** Run `fn` under a job lease, mapping LOCK_BUSY onto the orchestrator's skip result. */
async function underLock(
  key: string,
  fn: () => Promise<Record<string, unknown>>,
): Promise<{ skipped: true } | { skipped: false; detail: Record<string, unknown> }> {
  const out = await withJobLock(key, fn);
  if (out === LOCK_BUSY) return { skipped: true };
  return { skipped: false, detail: out };
}

/**
 * The jobs, in the order the route ran them.
 *
 * Order is load-bearing at the ends. runSweep is first because listForSweep puts `pending` and
 * `tearing_down` rows first precisely so onboarding feedback does not queue behind the fleet.
 * The report chain is last because it is the longest: its prewarm generates briefs until
 * PREWARM_STOP_MS into the pass, and delivery follows it. The update check sits second: it is
 * bounded (one 5 s network call and a capped account read) and the update notice
 * should not wait behind the prunes.
 *
 * Five jobs: the sweep, the update check, the auth-attempts prune, the audit prune and the report chain.
 */
export function liveJobsPassDeps(now: Date): JobsPassDeps {
  const jobs: JobSpec[] = [
    {
      name: "sweep",
      failureEvent: OPS_EVENTS.sweepFailure,
      run: () => underLock(JOB_LOCKS.sweep, async () => ({ ...(await runSweep(liveSweepDeps)) })),
    },
    {
      // No job lock: its own cadence marker (lib/update-check/job.ts) is the guard, and an overlapping
      // pass running the check twice downloads one small file twice.
      name: "update_check",
      failureEvent: OPS_EVENTS.updateCheckFailure,
      run: () => updateCheckJob(liveUpdateCheckJobDeps()),
    },
    {
      name: "auth_attempts_prune",
      failureEvent: OPS_EVENTS.authAttemptsPruneFailure,
      run: async () => ({
        skipped: false,
        detail: { ...(await pruneAuthAttempts(liveAuthPruneDeps(now))) },
      }),
    },
    {
      name: "audit_prune",
      failureEvent: OPS_EVENTS.auditPruneFailure,
      run: async () => ({
        skipped: false,
        detail: { ...(await pruneAuditEvents(liveAuditPruneDeps(now))) },
      }),
    },
    {
      name: "report_prewarm",
      failureEvent: OPS_EVENTS.reportChainFailure,
      run: () =>
        underLock(JOB_LOCKS.reportPrewarm, async () => {
          // Measured from the pass's start (`now`), not from here: see PREWARM_STOP_MS.
          const { warmed, deferred, deadlineHit } = await prewarmReports(livePrewarmDeps, {
            stopAt: now.getTime() + PREWARM_STOP_MS,
          });
          const [email, slack] = await Promise.allSettled([
            deliverReports({ ...liveDeliverDeps, now: new Date() }),
            deliverSlackReports(liveDeliverSlackDeps),
          ]);
          const out = {
            warmed,
            // Accounts left for the next pass because the prewarm reached its stop time. Normal in
            // the first passes of a week above about 10 accounts; still true 6 hours into a week,
            // the install is past the supported account count.
            deferred,
            prewarmStopped: deadlineHit,
            emailSent: email.status === "fulfilled" ? email.value.sent : 0,
            emailSkipped: email.status === "fulfilled" ? email.value.skipped : 0,
            slackSent: slack.status === "fulfilled" ? slack.value.sent : 0,
            slackSkipped: slack.status === "fulfilled" ? slack.value.skipped : 0,
            slackFailed: slack.status === "fulfilled" ? slack.value.failed : 0,
            // allSettled swallows rejections by design, so a lane that failed outright would
            // otherwise be indistinguishable from one that sent nothing.
            deliveryFailures: [email, slack].filter((r) => r.status === "rejected").length,
          };
          logOpsInfo(OPS_EVENTS.reportPrewarmComplete, { ...out });
          return out;
        }),
    },
  ];

  return {
    jobs,
    logInfo: logOpsInfo,
    logError: logOpsError,
    now: () => Date.now(),
    deadlineMs: JOBS_PASS_DEADLINE_MS,
  };
}
