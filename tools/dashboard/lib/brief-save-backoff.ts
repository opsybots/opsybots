// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { sql } from "drizzle-orm";
import type { TenancyDb } from "@/lib/tenancy/db";
import { claimLease } from "@/lib/tenancy/job-lock";

/**
 * A weekly brief that was generated but could not be saved to the account's report archive
 * (#657), recorded so the next pass does not pay for it again.
 *
 * Without this, a save that keeps failing (an SCP, bucket policy or key policy that denies the
 * reader role's write to `_reports/`) left no archived report, so every 10-minute prewarm pass
 * found nothing cached and generated again: a full-tier read and a Bedrock call each time, in
 * the customer's account, with nothing alarming in a customer install. The marker caps that at
 * one attempt per window, and the Reports status strip reads it to say why there is no report.
 *
 * It is a `job_leases` row because that table is already the per-account expiring row the brief
 * uses (`briefRegenLeaseKey`), so this needs no migration. The key differs from the Regenerate
 * lease's, so a failed save never refuses a person's Regenerate, which is the one path that can
 * prove a fixed bucket works. Starting an active backoff does not extend it: the window runs from
 * the first failure, and the attempt after it either saves or starts the next one.
 */
export const BRIEF_SAVE_BACKOFF_MS = 6 * 60 * 60 * 1000;

export function briefSaveBackoffKey(tenantId: string, accountId: string): string {
  return `brief-save-failed:${tenantId}:${accountId}`;
}

export async function startBriefSaveBackoff(
  db: TenancyDb,
  tenantId: string,
  accountId: string,
  ttlMs: number = BRIEF_SAVE_BACKOFF_MS,
): Promise<void> {
  await claimLease(db, briefSaveBackoffKey(tenantId, accountId), ttlMs);
}

export async function briefSaveBackoffActive(
  db: TenancyDb,
  tenantId: string,
  accountId: string,
): Promise<boolean> {
  const { rows } = await db.execute<{ active: number }>(sql`
    select 1 as active from job_leases
    where name = ${briefSaveBackoffKey(tenantId, accountId)} and expires_at > now()`);
  return rows.length > 0;
}

/** Any holder: the marker records a fact about the account, not a claim someone must release. */
export async function clearBriefSaveBackoff(
  db: TenancyDb,
  tenantId: string,
  accountId: string,
): Promise<void> {
  await db.execute(sql`delete from job_leases where name = ${briefSaveBackoffKey(tenantId, accountId)}`);
}
