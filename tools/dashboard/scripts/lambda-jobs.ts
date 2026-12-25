// SPDX-License-Identifier: Apache-2.0
/**
 * The LAMBDA adapter for one background pass (serverless roadmap Phase 2).
 *
 * scripts/run-jobs.ts is the sibling PROCESS adapter and stays as the way to run a pass locally
 * (`pnpm jobs:run`). lib/jobs/pass.ts is shared.
 *
 * Two things differ from the process adapter, both because the runtime differs.
 *
 * NO process.exit AND NO FLUSH DELAY. That machinery exists because `process.exit` abandons
 * buffered writes on an asynchronous stdout pipe, which could drop the very marker a metric
 * filter is matching. A Lambda handler signals failure by THROWING, and the runtime flushes before it
 * freezes the environment (verified 2026-09-21: markers from warm invocations returning in about
 * 2 ms all reached CloudWatch). So there is nothing to force and nothing to wait for.
 *
 * THE WATCHDOG IS A RACE, NOT A KILL. The process adapter can kill its own process; a handler
 * cannot. Racing the pass against a timer guarantees only the MARKER: on a timeout the catch
 * below emits jobs_pass_failure before rethrowing, whatever the pass itself is still doing. It
 * does NOT guarantee the invocation ends promptly. The `finally` awaits closePool(), and `pg`'s
 * `pool.end()` waits for every checked-out client to be released; nothing here sets a
 * statement_timeout, so a pass wedged INSIDE a query holds its client checked out, closePool()
 * never resolves, and the handler's own promise never settles either. In that shape Lambda's own
 * timeout (JOBS_LAMBDA_TIMEOUT_MS) is the real backstop, and it is why the watchdog is set BELOW
 * it: tearing the environment down is what finally frees the wedged connection.
 *
 * A promise cannot be cancelled, and the case above is not the only shape the wedge can take. If
 * the pass is instead wedged on something holding NO pg client (an S3, SES or Bedrock call, a
 * bare fetch), closePool() resolves promptly, the handler's promise rejects on schedule, and
 * Lambda FREEZES the execution environment rather than tearing it down, since a rejection is an
 * ordinary response, not a crash. The abandoned pass's own promise is still pending inside that
 * frozen environment, and it resumes wherever it left off inside whichever LATER invocation
 * reuses that same environment, up to ten minutes later at this cadence, and can go on to emit a
 * second jobs_pass_complete for a pass the caller already gave up on. That is
 * accepted: a job running beside another pass's is a cost, not a correctness problem
 * (lib/tenancy/job-lock.ts).
 *
 * A SECOND EVENT SHAPE rides this function since 2026-09-23: `{ opsybotsBrief: {...} }`, sent
 * asynchronously by the /reports Regenerate action. `handler` routes it to
 * lib/jobs/brief-regenerate.ts BEFORE anything below runs, and that path takes no job lease,
 * never throws and never emits jobs_pass_complete or jobs_pass_failure, so the scheduled pass and
 * its markers see nothing of it.
 */
import { runJobsPass, type JobsPassSummary } from "../lib/jobs/pass";
import { liveJobsPassDeps } from "../lib/jobs/pass-live";
import { JOBS_PASS_DEADLINE_MS, JOBS_WATCHDOG_MS } from "../lib/jobs/limits";
import { closePool } from "../lib/tenancy/db";
import { logOpsError, logOpsInfo, OPS_EVENTS } from "../lib/observability/ops-event";
import { parseBriefRequest } from "../lib/brief-regen-request";
import {
  runBriefRegenerate,
  liveBriefRegenerateDeps,
  type BriefRegenerateSummary,
} from "../lib/jobs/brief-regenerate";

export interface LambdaJobsDeps {
  runPass: () => Promise<JobsPassSummary>;
  closePool: () => Promise<void>;
  watchdogMs: number;
}

class JobsWatchdogError extends Error {
  constructor(afterMs: number) {
    super(`jobs watchdog fired after ${afterMs}ms`);
    this.name = "JobsWatchdogError";
  }
}

function errorName(err: unknown): string {
  return err instanceof Error && err.name ? err.name : "unknown";
}

/** The testable core. `handler` is this wired to the live dependencies. */
export async function runPass(deps: LambdaJobsDeps): Promise<JobsPassSummary> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const watchdog = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new JobsWatchdogError(deps.watchdogMs)), deps.watchdogMs);
  });

  try {
    const summary = await Promise.race([deps.runPass(), watchdog]);
    // NO jobs_pass_failure here even when summary.failures > 0. A failing job already emitted
    // its own marker, and jobs_pass_failure means "the pass as a whole died". EventBridge
    // invokes this handler asynchronously, and Lambda discards the response payload unless an
    // on-success destination is configured (none is), so the count below never reaches anywhere
    // Lambda records; it travels only on the jobs_pass_complete marker lib/jobs/pass.ts emits.
    // The return value exists for the test harness that calls runPass directly, not for Lambda.
    return summary;
  } catch (err) {
    logOpsError(OPS_EVENTS.jobsPassFailure, {
      reason: err instanceof JobsWatchdogError ? "watchdog" : "threw",
      ...(err instanceof JobsWatchdogError
        ? { afterMs: deps.watchdogMs }
        : { error: errorName(err) }),
    });
    // Rethrow so the invocation is recorded as an error. That is harmless because the dashboard
    // template's JobsInvokeConfig sets MaximumRetryAttempts to 0: EventBridge's default async-invoke
    // retry would otherwise fire a second, overlapping invocation a few seconds later, racing the
    // lease for nothing, given that the pass runs again in ten minutes anyway.
    throw err;
  } finally {
    clearTimeout(timer);
    // Never let a pool-close failure mask the pass's own outcome.
    await deps.closePool().catch(() => {});
  }
}

/**
 * FAULT INJECTION, for proving the jobs alarms and markers fire. Three of those faults cannot be
 * tripped from outside: the watchdog and the pass deadline are constants, and nothing external can
 * make the orchestrator throw. So an operator invokes the function directly with a payload such as
 *
 *   aws lambda invoke --function-name <prefix>-dashboard-jobs --invocation-type Event \
 *     --cli-binary-format raw-in-base64-out --payload '{"opsybotsInject":{"throw":true}}' /dev/null
 *
 * Why the PAYLOAD and not an environment variable: a scheduled EventBridge event has a fixed shape
 * and never carries `opsybotsInject` (and one with `source: "aws.events"` is refused even if it
 * did), sending a payload needs lambda:InvokeFunction, and nothing is left
 * set on the function afterwards to forget. The dashboard's task role (the web tier) does now hold
 * invoke on this function too, for the report Regenerate, but its only caller builds an
 * `opsybotsBrief` payload on the server, which the handler routes before any injection is parsed,
 * and that role is also the role the function runs as, so reaching this path grants no privilege.
 *
 * Exactly one fault per invocation; anything else runs a normal pass, and the absence of the
 * jobs_fault_injected audit marker says so:
 *   {"throw": true}          the pass throws before any job runs         -> reason "threw"
 *   {"watchdogMs": N}        a pass that never settles, raced at N ms    -> reason "watchdog"
 *                            (1 <= N <= JOBS_WATCHDOG_MS; no real job runs)
 *   {"deadlineMs": N}        the real pass with deadline N ms            -> deadlineHit: true
 *                            (0 <= N <= JOBS_PASS_DEADLINE_MS; 0 skips every job before it starts)
 */
export type JobsFaultInjection = { throw: true } | { watchdogMs: number } | { deadlineMs: number };

function intIn(v: unknown, lo: number, hi: number): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= lo && v <= hi;
}

export function parseInjection(event: unknown): JobsFaultInjection | null {
  if (!event || typeof event !== "object" || Array.isArray(event)) return null;
  const ev = event as Record<string, unknown>;
  if (ev.source === "aws.events") return null;
  const raw = ev.opsybotsInject;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const f = raw as Record<string, unknown>;
  const keys = Object.keys(f);
  if (keys.length !== 1) return null;
  if (f.throw === true) return { throw: true };
  if (intIn(f.watchdogMs, 1, JOBS_WATCHDOG_MS)) return { watchdogMs: f.watchdogMs };
  if (intIn(f.deadlineMs, 0, JOBS_PASS_DEADLINE_MS)) return { deadlineMs: f.deadlineMs };
  return null;
}

class InjectedFault extends Error {
  constructor() {
    super("injected fault (an operator's opsybotsInject payload)");
    this.name = "InjectedFault";
  }
}

/** The live pieces `prepareInvocation` wires together. `deadlineMs` overrides the pass deadline. */
export interface LiveJobsHooks {
  runPass(deadlineMs?: number): Promise<JobsPassSummary>;
  closePool(): Promise<void>;
}

/** Turns an invocation event into the dependencies `runPass` runs with. Testable without a DB. */
export function prepareInvocation(event: unknown, live: LiveJobsHooks): LambdaJobsDeps {
  const fault = parseInjection(event);
  if (fault) logOpsInfo(OPS_EVENTS.jobsFaultInjected, { ...fault });
  const base = { closePool: live.closePool, watchdogMs: JOBS_WATCHDOG_MS };
  if (!fault) return { ...base, runPass: () => live.runPass(undefined) };
  if ("throw" in fault) {
    return {
      ...base,
      runPass: async () => {
        throw new InjectedFault();
      },
    };
  }
  if ("watchdogMs" in fault) {
    // A pass that never settles and touches nothing, so the watchdog fires cleanly with no real
    // work left running inside the frozen environment afterwards.
    return { ...base, watchdogMs: fault.watchdogMs, runPass: () => new Promise<never>(() => {}) };
  }
  return { ...base, runPass: () => live.runPass(fault.deadlineMs) };
}

/**
 * TWO EVENT SHAPES (the reports read-only and Regenerate spec,
 * 4.3). An event naming `opsybotsBrief` is a weekly-report Regenerate request from the web tier and
 * takes the brief path, a malformed one included: parseBriefRequest answers non-null for every
 * event that names the key, so a bad payload is refused and logged and can NEVER fall through to a
 * pass. That is why this check runs FIRST, ahead of prepareInvocation's fault injection. Anything
 * else, a scheduled EventBridge event above all, runs the pass exactly as before.
 */
export async function handler(event?: unknown): Promise<JobsPassSummary | BriefRegenerateSummary> {
  const brief = parseBriefRequest(event);
  if (brief) return runBriefRegenerate(brief, liveBriefRegenerateDeps());
  return runPass(
    prepareInvocation(event, {
      runPass: (deadlineMs) => {
        const deps = liveJobsPassDeps(new Date());
        return runJobsPass(deadlineMs === undefined ? deps : { ...deps, deadlineMs });
      },
      closePool,
    }),
  );
}
