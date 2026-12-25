// SPDX-License-Identifier: Apache-2.0
"use server";

import { requireRole } from "@/lib/auth/rbac";
import { Forbidden } from "@/lib/auth/errors";
import { requireTenantAccess } from "@/lib/entitlement/guard";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { contextForAccount } from "@/lib/multiaccount/context";
import { viewSourcesFor } from "@/lib/view-sources";
import { liveReportArchive } from "@/lib/aws/report-archive";
import { currentWeekStatus, regenerateLanded, type CurrentWeekStatus } from "@/lib/report-status";
import { weekStartOf } from "@/lib/week";
import { getDb } from "@/lib/tenancy/db";
import { claimLease, releaseLease, leaseHeld, JOB_LEASE_TTL_MS } from "@/lib/tenancy/job-lock";
import { briefRegenLeaseKey, briefRequestPayload } from "@/lib/brief-regen-request";
import { invokeJobsAsync, jobsFunctionName } from "@/lib/aws/jobs-invoke";
import { auditedGate, recordFor, auditBestEffort } from "@/lib/audit/gate";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";

export type RegenerateResult =
  | { ok: true; baseline: string | null; alreadyRunning: boolean }
  | { ok: false; message: string };

/**
 * Ask the jobs Lambda to regenerate this week's brief for one account, and return at once.
 * Spec: the reports read-only and Regenerate spec, 4.2.
 *
 * Offered only when the week is missing, stale or degraded (D1, enforced HERE, not just by hiding
 * the button); editor or admin (D2); one in flight per account, through a lease the jobs Lambda
 * releases when it finishes. Never generates in this request: the invoke is asynchronous.
 */
export async function requestReportRegenerate(accountId: string): Promise<RegenerateResult> {
  await requireTenantAccess();
  const g = await auditedGate("editor", AUDIT_ACTIONS.reportRegenerateRequested, {
    type: "connected_account",
    id: accountId,
  });
  if (!g.ok) return { ok: false, message: "Editors only." };
  const fn = jobsFunctionName();
  if (!fn) return { ok: false, message: "Regeneration isn't available in this environment." };

  const tenantId = g.ctx.tenantId;
  const account = await getAccountsRepo().getForTenant(tenantId, accountId, g.ctx.scope);
  if (!account) return { ok: false, message: "Account is not active." };

  // The header tier goes through the S3 cache (listings up to 60 s old), so at worst this refuses
  // a regenerate for a run that landed within the last minute. The snapshot read is live.
  const ctx = contextForAccount(account);
  let status: CurrentWeekStatus;
  let baseline: string | null;
  try {
    const [views, snapshot] = await Promise.all([
      viewSourcesFor(ctx).headers(),
      liveReportArchive.getReport(weekStartOf(new Date()), ctx),
    ]);
    status = currentWeekStatus(snapshot, views);
    baseline = snapshot?.generatedAt ?? null;
  } catch {
    return { ok: false, message: "Couldn't read this account's scan data. Try again shortly." };
  }
  if (status.kind === "current") return { ok: false, message: "Already up to date." };

  // Claim BEFORE the side effect (#336). Busy means a regeneration is already underway for this
  // account, so the caller polls that one and nothing is spent twice.
  const db = getDb();
  const key = briefRegenLeaseKey(tenantId, accountId);
  const lease = await claimLease(db, key, JOB_LEASE_TTL_MS);
  if (!lease) return { ok: true, baseline, alreadyRunning: true };

  try {
    await invokeJobsAsync(fn, briefRequestPayload({ tenantId, accountId, lease }));
  } catch {
    // Nothing will ever release this claim if the event never reached the function.
    await releaseLease(db, key, lease).catch(() => {});
    return { ok: false, message: "Couldn't start regeneration. Try again in a minute." };
  }

  await auditBestEffort(AUDIT_ACTIONS.reportRegenerateRequested, () =>
    recordFor(
      g.ctx,
      AUDIT_ACTIONS.reportRegenerateRequested,
      "success",
      { type: "connected_account", id: accountId, label: account.label },
      { status: status.kind },
    ),
  );
  return { ok: true, baseline, alreadyRunning: false };
}

export interface RegeneratePoll {
  /** This week's snapshot moved off the baseline: a new report landed. */
  done: boolean;
  /** The regeneration is over (its lease is gone), whether or not it wrote a report (#656). */
  finished: boolean;
}

const STILL_WAITING: RegeneratePoll = { done: false, finished: false };

/**
 * Poll for the regenerated snapshot. Editor-gated with plain requireRole, like pollForNewRun: it
 * runs on an interval, so it is not audited.
 *
 * `finished` comes from the lease (#656). The jobs Lambda releases `brief-regen:<tenant>:<account>`
 * on every exit, so a lease that is gone means the run is over, and a run that wrote nothing
 * (already current, refused, failed) no longer keeps the button waiting its full 6 minutes. The
 * lease is read BEFORE the snapshot, never beside it: the Lambda saves the report and then releases
 * the lease, so a lease read first that finds it gone guarantees the snapshot read after it sees
 * whatever that run saved. A failed read of either keeps polling, as before.
 */
export async function pollReportRegenerate(
  accountId: string,
  baseline: string | null,
): Promise<RegeneratePoll> {
  await requireTenantAccess();
  try {
    await requireRole("editor");
  } catch (e) {
    if (e instanceof Forbidden) return STILL_WAITING;
    throw e;
  }
  const { tenantId, scope } = await resolveTenant();
  const account = await getAccountsRepo().getForTenant(tenantId, accountId, scope);
  if (!account) return STILL_WAITING;
  const running = await leaseHeld(getDb(), briefRegenLeaseKey(tenantId, accountId)).catch(() => true);
  let generatedAt: string | null;
  try {
    const snap = await liveReportArchive.getReport(weekStartOf(new Date()), contextForAccount(account));
    generatedAt = snap?.generatedAt ?? null;
  } catch {
    return STILL_WAITING;
  }
  return { done: regenerateLanded(baseline, generatedAt), finished: !running };
}
