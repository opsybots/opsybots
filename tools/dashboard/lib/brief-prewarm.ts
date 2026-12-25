// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { SweepRow } from "@/lib/tenancy/accounts-repo";
import { contextForAccount } from "@/lib/multiaccount/context";
import { viewSourcesFor } from "@/lib/view-sources";
import { ensureReportWithOutcome, PREWARM_SETTLE_MS, type EnsureResult } from "@/lib/brief-ensure";
import { weekStartOf } from "@/lib/week";
import { logOpsError, OPS_EVENTS } from "@/lib/observability/ops-event";

export interface PrewarmDeps {
  list(): Promise<SweepRow[]>;
  ensureFor(row: SweepRow): Promise<void>;
}

/**
 * Whether the prewarm should still pay to refresh this account's brief for the week.
 *
 * Pure so the policy is testable without a database. Two ways to be done:
 *
 * - the week's brief has been DELIVERED on some channel, so the artifact has served its purpose
 *   and further regeneration is read by nobody (a person can still Regenerate from /reports);
 * - or it has SETTLED, the backstop for a tenant with no email subscriber and no Slack channel,
 *   which delivers nothing and would otherwise refresh forever.
 */
export function shouldRefreshStale(args: {
  delivered: boolean;
  weekStartedAt: number;
  now: number;
}): boolean {
  if (args.delivered) return false;
  return args.now - args.weekStartedAt < PREWARM_SETTLE_MS;
}

export interface PrewarmAccountDeps {
  saveBackoffActive(row: SweepRow): Promise<boolean>;
  ensure(row: SweepRow): Promise<EnsureResult>;
  startSaveBackoff(row: SweepRow): Promise<void>;
}

/**
 * One account's prewarm, around the save-failure backoff (lib/brief-save-backoff.ts, #657).
 *
 * A brief that was generated but could not be saved leaves no archived report, so without the
 * backoff the next pass finds nothing cached and pays for the full-tier read and the Bedrock call
 * again, every 10 minutes. While the backoff is active the account is skipped before anything is
 * read. An unreadable backoff also skips, failing toward NOT spending, the same direction as the
 * delivery-ledger read below. Never throws past its own row: the caller isolates rows anyway, but
 * a backoff write failing must not turn a recorded failure into an unrecorded one.
 */
export async function prewarmAccount(row: SweepRow, deps: PrewarmAccountDeps): Promise<void> {
  const backingOff = await deps.saveBackoffActive(row).catch((err) => {
    console.error(`[brief-prewarm] save backoff read failed (account=${row.accountId})`, err);
    return true;
  });
  if (backingOff) return;
  const result = await deps.ensure(row);
  if (result.persisted) return;
  logOpsError(OPS_EVENTS.briefArchiveWriteFailed, {
    accountId: row.accountId,
    error: result.writeErrorName ?? "unknown",
  });
  await deps.startSaveBackoff(row).catch((err) => {
    console.error(`[brief-prewarm] save backoff write failed (account=${row.accountId})`, err);
  });
}

export interface PrewarmOptions {
  /**
   * When to stop starting accounts, on the `now` clock. REQUIRED, not defaulted: the live pass
   * sets it from the pass's own start (PREWARM_STOP_MS, lib/jobs/limits.ts), and an optional
   * field would let a new caller run the prewarm unbounded again, which is what it was.
   */
  stopAt: number;
  /** Injected for tests. Defaults to Date.now. */
  now?: () => number;
}

export interface PrewarmSummary {
  /** Accounts whose ensure finished without throwing. */
  warmed: number;
  /** Active accounts this pass did not start because the stop time had passed. */
  deferred: number;
  /** True when the stop time cut the pass short. Normal in the first passes of a week; still true
   *  hours into one means the week takes that long to reach every account's report. */
  deadlineHit: boolean;
}

/**
 * Ensure this week's report exists for every active connected account, until the stop time.
 * Per-row errors are isolated.
 *
 * The stop is checked BEFORE each account, never during one: a brief is a Bedrock call, and
 * abandoning one halfway would throw away what it already paid for. So a pass runs past `stopAt`
 * by one account. The accounts it does not reach are not lost: the next pass lists them again, and
 * the ones this pass finished are cache hits there, so each pass moves further through the week.
 */
export async function prewarmReports(deps: PrewarmDeps, opts: PrewarmOptions): Promise<PrewarmSummary> {
  const now = opts.now ?? Date.now;
  const rows = (await deps.list()).filter((r) => r.status === "active");
  let warmed = 0;
  let started = 0;
  for (const r of rows) {
    if (now() >= opts.stopAt) break;
    started++;
    try {
      await deps.ensureFor(r);
      warmed++;
    } catch (err) {
      console.error(`[brief-prewarm] row failed (tenant=${r.tenantId} account=${r.accountId})`, err);
    }
  }
  const deferred = rows.length - started;
  return { warmed, deferred, deadlineHit: deferred > 0 };
}

export const livePrewarmDeps: PrewarmDeps = {
  list: async () => {
    const accountsRepo = await import("@/lib/tenancy/accounts-repo");
    // Bounded per pass (#183). See PREWARM_ROW_LIMIT for why this bound is larger than the
    // probe pass's and why sharing its staleness cursor is the right amount of machinery.
    return accountsRepo.getAccountsRepo().listForSweep(accountsRepo.PREWARM_ROW_LIMIT);
  },
  ensureFor: (r) => prewarmAccount(r, livePrewarmAccountDeps),
};

const livePrewarmAccountDeps: PrewarmAccountDeps = {
  saveBackoffActive: async (r) => {
    const [{ briefSaveBackoffActive }, { getDb }] = await Promise.all([
      import("@/lib/brief-save-backoff"),
      import("@/lib/tenancy/db"),
    ]);
    return briefSaveBackoffActive(getDb(), r.tenantId, r.accountId);
  },
  startSaveBackoff: async (r) => {
    const [{ startBriefSaveBackoff }, { getDb }] = await Promise.all([
      import("@/lib/brief-save-backoff"),
      import("@/lib/tenancy/db"),
    ]);
    await startBriefSaveBackoff(getDb(), r.tenantId, r.accountId);
  },
  ensure: async (r) => {
    const now = new Date();
    const week = weekStartOf(now);
    // A ledger read failure must not turn into "refresh forever": treat an unreadable ledger as
    // delivered, i.e. fail toward NOT spending. A brief that goes one cycle without a refresh is
    // recoverable; a fleet-wide regeneration storm on a database blip is the expensive direction.
    const delivered = await (async () => {
      try {
        const repo = (await import("@/lib/tenancy/report-deliveries-repo")).getReportDeliveriesRepo();
        return await repo.hasAnyDelivery(r.tenantId, r.accountId, week);
      } catch (err) {
        console.error(`[brief-prewarm] delivery ledger read failed (account=${r.accountId})`, err);
        return true;
      }
    })();
    const ctx = contextForAccount({
      accountId: r.accountId,
      label: r.accountId,
      roleArn: r.roleArn,
      externalId: r.externalId,
      region: r.region,
      resourcePrefix: r.resourcePrefix,
      bucket: r.bucket ?? undefined,
    });
    // Both tiers as thunks. The sweep runs every 10 minutes against every active account while
    // most agents run weekly, so the overwhelming majority of these calls are cache hits that
    // need only the header tier; the full tier is loaded on the one sweep per week that
    // actually regenerates. Passing already-loaded full views would pay for all of them.
    return ensureReportWithOutcome(r.tenantId, ctx, viewSourcesFor(ctx), now, undefined, {
      refreshStale: shouldRefreshStale({
        delivered,
        weekStartedAt: Date.parse(`${week}T00:00:00Z`),
        now: now.getTime(),
      }),
    });
  },
};
