// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { ProbeState } from "./verify";
import type { SweepRow } from "@/lib/tenancy/accounts-repo";
import { teardownOutcome } from "./teardown-url";
import { logOpsError, OPS_EVENTS } from "@/lib/observability/ops-event";

/**
 * Ceiling for the probe phase of one background pass.
 *
 * The pass runs in the scheduled jobs Lambda with no request in front of it, so no HTTP timeout
 * asks for this. The reason is that `listForSweep` orders `pending` and `tearing_down` rows first, specifically so a
 * human watching an account activate during onboarding is not queued behind the whole fleet.
 * That only pays off if the probe phase hands control to the rest of the pass promptly. Past
 * this, the jobs after it in the pass start late for no benefit.
 *
 * The inequality below is pinned by sweep-ceiling.test.ts. Getting it wrong is silent.
 */
export const PROBE_PHASE_CEILING_MS = 30_000;

/**
 * Reserved, inside the ceiling above, for the short jobs that still run after this phase in the
 * same pass: the retention prunes (the prune jobs in lib/jobs/pass-live.ts). Serialising an HTTP
 * response used to be in here too and is not any more, because there is no response to serialise.
 * Each of those prunes is a short, capped run of batched DB deletes, so this is generous.
 *
 * Only short, capped work belongs in this reserve. A job that scans tables or sends one email per
 * recipient does not fit inside 6s once the volume grows, and belongs as a job of its own in the
 * pass (lib/jobs/pass-live.ts). Such a job is never a reason to raise this number.
 *
 * A BUDGET ALLOCATION, NOT AN ENFORCED TIMEOUT. Nothing checks it at runtime; it exists so the
 * PROBE_PHASE_CEILING_MS inequality below accounts for work this module does not control, and so
 * that raising SWEEP_BUDGET_MS to consume the slack fails a test rather than quietly eating the
 * margin. If those prunes ever grow past this, the fix is a real timeout on them, not a
 * smaller number here.
 */
export const SWEEP_HANDLER_RESERVE_MS = 6_000;

/**
 * Wall-clock budget for one pass's probing loop (#183).
 *
 * The budget is checked BEFORE each row rather than mid-row, so a pass can overshoot by one
 * row's duration. The arithmetic that has to hold is therefore:
 *
 *     SWEEP_BUDGET_MS + PROBE_WORST_CASE_MS + SWEEP_HANDLER_RESERVE_MS < PROBE_PHASE_CEILING_MS
 *
 * which is pinned by a test in sweep-ceiling.test.ts, because getting it wrong is silent: the
 * probe phase just runs long under load, the jobs behind it start late, and nothing alarms
 * on it.
 *
 * The row limit in accounts-repo.ts is the other bound; see SWEEP_ROW_LIMIT for why both exist.
 */
export const SWEEP_BUDGET_MS = 15_000;

export interface SweepDeps {
  list(): Promise<SweepRow[]>;
  probe(row: SweepRow): Promise<ProbeState>;
  activate(tenantId: string, accountId: string): Promise<void>;
  disable(tenantId: string, accountId: string): Promise<void>;
  remove(tenantId: string, accountId: string): Promise<void>;
  /** Reconcile desired→live schedules for an active account. Returns ops applied. Genuinely
   *  OPTIONAL: an account that has never customized its schedule has nothing to reconcile, so a
   *  no-op is a valid configuration rather than a broken one. */
  reconcile?(row: SweepRow): Promise<number>;
  /**
   * Record that these rows were probed this pass, so the next pass moves on to the next stalest
   * ones.
   *
   * REQUIRED, unlike reconcile above, and the difference is the point. This was optional at
   * first, purely so existing tests could omit it, and a mutation dropping it from
   * `liveSweepDeps` survived the whole suite: `deps.markSwept?.()` short-circuits to a silent
   * no-op, so the sweep would re-claim the same page of accounts forever, never advance through
   * the fleet, and emit nothing at all. Not even the sweep_stamp_failure alarm catches that,
   * because nothing throws. A no-op here is never a valid configuration, so it is a compile
   * error instead.
   */
  markSwept(ids: string[]): Promise<void>;
}

export interface SweepSummary {
  /** Rows this pass claimed from the queue (bounded by SWEEP_ROW_LIMIT). */
  claimed: number;
  /** Rows actually probed. Below `claimed` only when the deadline cut the pass short. */
  checked: number;
  activated: number;
  disabled: number;
  removed: number;
  reconciled: number;
  /** True when the budget ran out mid-pass. Sustained truth means the fleet has outgrown one
   *  pass and coverage latency is now (fleet / SWEEP_ROW_LIMIT) x the sweep cadence. */
  deadlineHit: boolean;
}

export interface SweepOptions {
  /** Injected for tests. Defaults to Date.now. */
  now?: () => number;
  budgetMs?: number;
}

/**
 * Reconcile connected-account status from a live probe. Pure over injected I/O.
 *
 * BOUNDED AND RESUMABLE (#183). `deps.list()` returns at most SWEEP_ROW_LIMIT rows, stalest
 * first, and every row this pass touches is stamped via `markSwept`, so the next pass picks up
 * where this one stopped. Resumption is by staleness rather than by a stored cursor on purpose:
 * there is no cursor to lose on a crash, a mid-pass kill costs at most the rows already
 * stamped-but-unprobed, and "when was this account last probed" becomes a queryable fact rather
 * than an inference.
 *
 * The stamp happens in a `finally`, so it covers the throw path too. That is the load-bearing
 * half: stamping only on success would park a permanently failing account at the head of the
 * queue forever, where it would be re-probed every pass and starve everything behind it.
 */
export async function runSweep(
  deps: SweepDeps,
  opts: SweepOptions = {},
): Promise<SweepSummary> {
  const now = opts.now ?? Date.now;
  const deadline = now() + (opts.budgetMs ?? SWEEP_BUDGET_MS);
  const rows = await deps.list();
  let checked = 0;
  let activated = 0;
  let disabled = 0;
  let removed = 0;
  let reconciled = 0;
  let deadlineHit = false;
  let stampFailures = 0;
  let lastStampError = "unknown";
  for (const r of rows) {
    // Checked BEFORE the row, never mid-row: a probe is two AWS round trips and a possible
    // write, and abandoning one halfway buys nothing the next pass would not redo anyway.
    //
    // So a pass can overrun the budget by one row's duration. That is bounded only because the
    // AWS clients carry a request timeout (AWS_REQUEST_TIMEOUT_MS, lib/aws/client.ts): worst
    // case is budget + one timed-out probe, still inside PROBE_PHASE_CEILING_MS. Remove those
    // timeouts and this stops being a bound at all.
    if (now() >= deadline) {
      deadlineHit = true;
      break;
    }
    checked++;
    try {
      const state = await deps.probe(r);
      if (r.status === "pending" && state === "active") {
        await deps.activate(r.tenantId, r.accountId);
        activated++;
      } else if (r.status === "active") {
        if (state === "awaiting_stack") {
          // assume-role failed with a definite authz failure → trust/role revoked.
          await deps.disable(r.tenantId, r.accountId);
          disabled++;
        } else if (state === "unknown") {
          // transient probe failure (throttle/timeout/5xx) → leave as-is; don't disable or reconcile.
        } else if (state === "wrong_region") {
          // The role works but the bucket lives in another Region, so the row's stored Region is
          // not where the stack is. Leave it: disabling would be wrong (nothing broke) and
          // reconcile would retune rules in that same wrong Region.
        } else if (deps.reconcile) {
          // Active + role OK (active/scanning) → heal any schedule drift (e.g. a stack-update reset the rules).
          reconciled += await deps.reconcile(r);
        }
      } else if (r.status === "tearing_down" && teardownOutcome(state) === "torn_down") {
        // Reader role is gone → customer has deleted their stack. Remove the row.
        await deps.remove(r.tenantId, r.accountId);
        removed++;
      }
      // tearing_down + still_present → leave as-is; customer hasn't deleted yet.
    } catch (err) {
      // Per-row errors must not abort the whole sweep.
      console.error(`[sweep] row failed (tenant=${r.tenantId} account=${r.accountId})`, err);
    } finally {
      // One UPDATE per row rather than one batched UPDATE at the end. The batch would be a
      // single round trip, but a pass killed before it wrote would re-claim the identical rows
      // next time, which is the one failure mode a work queue must not have. ~2ms against two
      // AWS round trips is not a cost worth that risk.
      await deps.markSwept([r.id]).catch((err) => {
        // A single failed stamp costs one repeat probe next pass, nothing more, so it must not
        // abort the sweep. Counted rather than logged per row: see the marker below.
        stampFailures++;
        lastStampError = err instanceof Error ? err.name : "unknown";
      });
    }
  }
  if (stampFailures > 0) {
    // ONE marker per pass carrying a count, not one per row (#183 follow-up).
    //
    // This is the signal that the work queue has stopped advancing, and without it the failure
    // is silent in the worst possible way: a sweep that re-claims the same page forever still
    // returns 200, still finishes far inside its budget, and so never trips sweep_failure or
    // sweep_skipped either. It is fast and wrong. Below SWEEP_ROW_LIMIT accounts there is no
    // symptom at all, which means the regression would surface only at scale, long after it
    // landed. That is exactly the shape of the console.error that logged into the void for the
    // life of a feature before.
    //
    // Per pass rather than per row for two reasons: the log volume of a DB outage would
    // otherwise be one line per connected account every ten minutes, and a per-row count makes
    // the alarm threshold scale with fleet size, so it could not distinguish one bad pass on a
    // large fleet from a sustained failure on a small one.
    logOpsError(OPS_EVENTS.sweepStampFailure, {
      failed: stampFailures,
      checked,
      error: lastStampError,
    });
  }
  return { claimed: rows.length, checked, activated, disabled, removed, reconciled, deadlineHit };
}
