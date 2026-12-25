// SPDX-License-Identifier: Apache-2.0
/**
 * Time bounds for one background jobs pass. A leaf module with no imports, because
 * lib/tenancy/job-lock.ts derives the lease TTL from the watchdog and lib/jobs/pass-live.ts imports
 * job-lock.ts: keeping these in pass-live.ts would make the two modules import each other.
 */

/**
 * Default ceiling for one pass, checked before each job.
 *
 * Four constants rather than one, because the bounds below are enforced by different mechanisms:
 * this one decides whether to START the next job and lives in the pass, while JOBS_WATCHDOG_MS is
 * enforced by each adapter in its own way (scripts/run-jobs.ts's process adapter kills a process
 * already wedged inside one; scripts/lambda-jobs.ts's Lambda adapter races the pass against a
 * timer instead, since a handler cannot kill anything), and JOBS_LAMBDA_TIMEOUT_MS/
 * LAMBDA_MAX_TIMEOUT_MS record the ceiling the Lambda runtime itself enforces. 8 minutes leaves
 * the 10-minute cadence room to land the next pass without stacking.
 */
export const JOBS_PASS_DEADLINE_MS = 8 * 60_000;

/**
 * The hard bound on one jobs process, enforced by the process adapter.
 *
 * 13 minutes, and the number is now set by Lambda's ceiling rather than derived from the
 * deadline. It MUST fire before JOBS_LAMBDA_TIMEOUT_MS, because Lambda's own timeout leaves only
 * PLAIN TEXT (a REPORT line ending `Status: timeout` on this runtime), which matches no JSON metric
 * filter and carries none of the marker's detail. Lambda's Errors metric still counts the timeout,
 * but the watchdog's own marker says what happened; the backstop only says that something did.
 * Still 5 minutes clear of the deadline, so it only ever catches a genuine hang.
 */
export const JOBS_WATCHDOG_MS = 13 * 60_000;

/**
 * What the dashboard template (cloudformation/opsybots-dashboard.yaml) sets as the jobs function's
 * timeout. A BACKSTOP under the watchdog above, not the primary bound. Mirrored here rather than
 * left only in the template so limits.test.ts can assert the ordering the two files share.
 */
export const JOBS_LAMBDA_TIMEOUT_MS = 14 * 60_000;

/** Lambda's hard ceiling, not configurable. Recorded so the ordering invariant can assert it. */
export const LAMBDA_MAX_TIMEOUT_MS = 15 * 60_000;

/**
 * How far into a pass the report prewarm may START a brief, measured from the start of the PASS.
 *
 * A brief is one Bedrock call, about 30 seconds, one account after another, so without a stop the
 * prewarm grew with the fleet and a regeneration pass at a few dozen accounts ran into the
 * watchdog (measured by lib/jobs/jobs-pass.scale.ts). With it, a pass generates what fits and the
 * next pass carries on: a brief that was saved is a cache hit the next time, so nothing is redone.
 *
 * Measured from the pass rather than from the prewarm, because the jobs before it (the sweep and
 * the update check's account read) take longer as the fleet grows, and a stop measured from a late
 * start would still run the pass into the watchdog. Checked BEFORE each account, so a pass runs
 * past it by one brief; limits.test.ts pins that one brief's Bedrock timeout and
 * REPORT_DELIVERY_RESERVE_MS still fit before JOBS_WATCHDOG_MS.
 */
export const PREWARM_STOP_MS = 6 * 60_000;

/**
 * Time kept, after the prewarm stops, for the email and Slack delivery that follow it in the same
 * job. A BUDGET ALLOCATION, NOT AN ENFORCED TIMEOUT: nothing checks it at runtime. It exists so the
 * PREWARM_STOP_MS inequality in limits.test.ts accounts for work the prewarm does not control, and
 * so raising PREWARM_STOP_MS into this margin fails a test. Delivery over 400 accounts that were all
 * delivered already measured 85 seconds (`pnpm bench:jobs`).
 */
export const REPORT_DELIVERY_RESERVE_MS = 3 * 60_000;

/**
 * The bound on one Slack post, from connecting to the last byte of the answer read. Slack answers
 * in well under a second, so 10 means it is not going to, and one stuck webhook must not hold up
 * the channels behind it.
 */
export const SLACK_POST_TIMEOUT_MS = 10_000;

/** The gap between two posts to one channel. Slack allows about one a second for each webhook. */
export const SLACK_POST_SPACING_MS = 1_100;

/**
 * How long after Slack delivery begins it may still START a post; the next pass carries on with the
 * rest. 2.5 minutes, so that this plus one post's timeout stays inside
 * REPORT_DELIVERY_RESERVE_MS.
 */
export const SLACK_DELIVERY_BUDGET_MS = 150_000;

/**
 * How many messages a channel may refuse in one pass, with nothing through to it all week, before it
 * is left for the next one. Otherwise a channel that refuses everything would use the whole delivery
 * budget, and later accounts' own channels would never get a post. 10, because a few briefs refused
 * for their content must not hide the next good one.
 */
export const SLACK_CHANNEL_REFUSALS_MAX = 10;

/**
 * How long a channel Slack has refused is left alone before it is tried again. A revoked or
 * archived webhook does not mend in minutes, and an hour still picks up one fixed in Slack without
 * anybody doing anything here.
 */
export const SLACK_CHANNEL_RETRY_MS = 60 * 60_000;
