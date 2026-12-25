// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { SweepRow } from "@/lib/tenancy/accounts-repo";
import { ensureReportWithOutcome, type EnsureResult } from "@/lib/brief-ensure";
import { contextForAccount } from "@/lib/multiaccount/context";
import { viewSourcesFor } from "@/lib/view-sources";
import { briefRegenLeaseKey, type BriefRequest, type ParsedBriefRequest } from "@/lib/brief-regen-request";
import { JOBS_WATCHDOG_MS } from "@/lib/jobs/limits";
import { logOpsError, logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";

/**
 * The jobs Lambda's SECOND event shape: regenerate one account's weekly brief on request.
 * Spec: the reports read-only and Regenerate spec, 4.3.
 *
 * It shares the function, and therefore the template's two function-scoped jobs alarms (errors, and
 * the heartbeat on Invocations), with the scheduled pass. That is why it NEVER throws (the errors
 * alarm trips on one thrown invocation), and why it is one more invocation the heartbeat counts,
 * which cannot tell it from a scheduled tick. It bounds itself with the pass's own
 * JOBS_WATCHDOG_MS (below the 840 s Lambda timeout), takes no job lease of the pass's, and emits
 * its own markers, never jobs_pass_complete or jobs_pass_failure.
 *
 * The watchdog is a race, not a kill, exactly as in scripts/lambda-jobs.ts: an abandoned
 * generation can resume inside a later invocation of the same environment and write its
 * snapshot.
 */

export type BriefRegenerateOutcome = "regenerated" | "already_current" | "degraded" | "refused";

export interface BriefRegenerateSummary {
  outcome: BriefRegenerateOutcome | "failed";
  reason?: string;
  durationMs: number;
}

export interface BriefRegenerateDeps {
  getAccount(tenantId: string, accountId: string): Promise<SweepRow | null>;
  ensure(row: SweepRow): Promise<EnsureResult>;
  releaseLease(key: string, holder: string): Promise<void>;
  /** The save-failure backoff (lib/brief-save-backoff.ts, #657): started when a generated brief
   *  could not be saved, cleared once one was. */
  startSaveBackoff(tenantId: string, accountId: string): Promise<void>;
  clearSaveBackoff(tenantId: string, accountId: string): Promise<void>;
  closePool(): Promise<void>;
  watchdogMs: number;
}

class BriefWatchdogError extends Error {
  constructor(afterMs: number) {
    super(`brief regenerate watchdog fired after ${afterMs}ms`);
    this.name = "BriefWatchdogError";
  }
}

/** A brief generated but not saved (#657): a failure of this run, not a success to report. */
class BriefWriteFailedError extends Error {
  constructor(readonly writeErrorName: string) {
    super("the generated brief could not be saved to the report archive");
    this.name = "BriefWriteFailedError";
  }
}

function errorName(err: unknown): string {
  if (err instanceof BriefWriteFailedError) return err.writeErrorName;
  return err instanceof Error && err.name ? err.name : "unknown";
}

function failureReason(err: unknown): string {
  if (err instanceof BriefWatchdogError) return "watchdog";
  if (err instanceof BriefWriteFailedError) return "write_failed";
  return "threw";
}

async function decide(
  req: BriefRequest,
  deps: BriefRegenerateDeps,
): Promise<{ outcome: BriefRegenerateOutcome; reason?: string }> {
  const row = await deps.getAccount(req.tenantId, req.accountId);
  if (!row || row.status !== "active") return { outcome: "refused", reason: "account_inactive" };
  const { outcome, persisted, writeErrorName } = await deps.ensure(row);
  // A brief that exists only in memory cannot be shown or delivered, so it is this run's failure
  // (brief_regenerate_failed, reason write_failed), never "regenerated". The backoff tells the
  // prewarm not to pay for it again, and tells the Reports strip why there is no report. A
  // failed backoff write must not mask either outcome, so both are best effort.
  if (!persisted) {
    await deps.startSaveBackoff(req.tenantId, req.accountId).catch(() => {});
    throw new BriefWriteFailedError(writeErrorName ?? "unknown");
  }
  await deps.clearSaveBackoff(req.tenantId, req.accountId).catch(() => {});
  // ensureReport says "cached" when it served the archive without generating. Under this path's
  // policy (refreshStale and ignoreDegradedBackoff both true) that happens only for a healthy
  // snapshot already at the current dataVersion: current by the time this ran, usually because
  // the prewarm got there first.
  return { outcome: outcome === "cached" ? "already_current" : outcome };
}

export async function runBriefRegenerate(
  parsed: ParsedBriefRequest,
  deps: BriefRegenerateDeps,
): Promise<BriefRegenerateSummary> {
  const started = Date.now();
  const elapsed = () => Date.now() - started;

  if (!parsed.ok) {
    // No ids to trust and no lease to release: log the refusal and stop. Never a pass.
    const summary = { outcome: "refused" as const, reason: parsed.reason, durationMs: elapsed() };
    logOpsInfo(OPS_EVENTS.briefRegenerateComplete, summary);
    return summary;
  }

  const req = parsed.request;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const watchdog = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new BriefWatchdogError(deps.watchdogMs)), deps.watchdogMs);
  });

  try {
    const decided = await Promise.race([decide(req, deps), watchdog]);
    const summary: BriefRegenerateSummary = { ...decided, durationMs: elapsed() };
    logOpsInfo(OPS_EVENTS.briefRegenerateComplete, { accountId: req.accountId, ...summary });
    return summary;
  } catch (err) {
    const reason = failureReason(err);
    logOpsError(OPS_EVENTS.briefRegenerateFailed, {
      accountId: req.accountId,
      reason,
      error: errorName(err),
    });
    return { outcome: "failed", reason, durationMs: elapsed() };
  } finally {
    clearTimeout(timer);
    // Release BEFORE closing the pool, since the delete needs a connection. A failed release is
    // not recoverable here and must not mask the outcome: the lease's TTL clears it.
    await deps.releaseLease(briefRegenLeaseKey(req.tenantId, req.accountId), req.lease).catch(() => {});
    await deps.closePool().catch(() => {});
  }
}

export function liveBriefRegenerateDeps(): BriefRegenerateDeps {
  return {
    // Repos and the pool behind dynamic imports, as lib/brief-prewarm.ts does, so importing this
    // module (the handler, its tests) does not initialize the database layer.
    getAccount: async (tenantId, accountId) =>
      (await import("@/lib/tenancy/accounts-repo")).getAccountsRepo().getSweepRow(tenantId, accountId),
    ensure: (row) => {
      // The same SweepRow-to-context mapping lib/brief-prewarm.ts's ensureFor uses. This label is
      // only stored with the report. Readers see the account's current one, so the ID stands in.
      const ctx = contextForAccount({
        accountId: row.accountId,
        label: row.accountId,
        roleArn: row.roleArn,
        externalId: row.externalId,
        region: row.region,
        resourcePrefix: row.resourcePrefix,
        bucket: row.bucket ?? undefined,
      });
      return ensureReportWithOutcome(row.tenantId, ctx, viewSourcesFor(ctx), new Date(), undefined, {
        refreshStale: true,
        ignoreDegradedBackoff: true,
      });
    },
    releaseLease: async (key, holder) => {
      const [{ releaseLease }, { getDb }] = await Promise.all([
        import("@/lib/tenancy/job-lock"),
        import("@/lib/tenancy/db"),
      ]);
      await releaseLease(getDb(), key, holder);
    },
    startSaveBackoff: async (tenantId, accountId) => {
      const [{ startBriefSaveBackoff }, { getDb }] = await Promise.all([
        import("@/lib/brief-save-backoff"),
        import("@/lib/tenancy/db"),
      ]);
      await startBriefSaveBackoff(getDb(), tenantId, accountId);
    },
    clearSaveBackoff: async (tenantId, accountId) => {
      const [{ clearBriefSaveBackoff }, { getDb }] = await Promise.all([
        import("@/lib/brief-save-backoff"),
        import("@/lib/tenancy/db"),
      ]);
      await clearBriefSaveBackoff(getDb(), tenantId, accountId);
    },
    closePool: async () => (await import("@/lib/tenancy/db")).closePool(),
    watchdogMs: JOBS_WATCHDOG_MS,
  };
}
