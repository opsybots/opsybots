// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { AUDIT_RETENTION_DAYS, AUDIT_PRUNE_CAP } from "./config";

const DAY_MS = 24 * 60 * 60 * 1000;

export interface AuditPruneDeps {
  now: Date;
  /** Delete at most AUDIT_PRUNE_CAP rows created strictly before `cutoff`. Returns rows removed. */
  deleteEventsBefore(cutoff: Date): Promise<number>;
}

export interface AuditPruneSummary {
  pruned: number;
  /** Echoed so the retention window is observable in the sweep response in prod. */
  cutoff: string;
  /** The pass filled its batch, so more rows remain. Not an error: the next tick continues. */
  capHit: boolean;
}

/**
 * Delete audit rows past the retention window (`AUDIT_RETENTION_DAYS`).
 *
 * Errors are NOT caught here. The caller decides: the sweep route logs and reports them rather
 * than letting a failed prune 500 the endpoint and skip report delivery, the same shape the
 * sign-in-attempts prune pass uses.
 */
export async function pruneAuditEvents(deps: AuditPruneDeps): Promise<AuditPruneSummary> {
  const cutoff = new Date(deps.now.getTime() - AUDIT_RETENTION_DAYS * DAY_MS);
  const pruned = await deps.deleteEventsBefore(cutoff);
  return { pruned, cutoff: cutoff.toISOString(), capHit: pruned >= AUDIT_PRUNE_CAP };
}
