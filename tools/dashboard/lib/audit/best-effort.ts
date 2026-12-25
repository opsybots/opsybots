// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { logOpsError, OPS_EVENTS } from "@/lib/observability/ops-event";
import type { AuditAction } from "./actions";

/**
 * Run an audit write that follows an effect which has ALREADY landed: an AWS call that
 * succeeded, a document already written to a customer's S3 bucket, or a database row committed
 * outside this call's own transaction (spec section 7.3). In that shape nothing can undo the
 * effect by throwing here, so a failed insert must not surface as a thrown error, telling the
 * caller (and the user) that their AWS call, S3 write, or row commit did not happen when it did.
 * On failure this emits OPS_EVENTS.auditWriteFailed instead, the only signal that the audit
 * trail has a hole for that action, and resolves normally either way.
 *
 * Do NOT reach for this around one of the `makeAuditRepo({ db: tx }).record(...)` calls inside
 * `withTx`. Those are the opposite case: the mutation and its audit row are meant to commit or
 * roll back TOGETHER, so a failing insert there must keep throwing, to abort the transaction.
 * Wrapping one here would let a membership change (or similar) commit with no audit trail at
 * all, silently, which is exactly what the transaction exists to prevent.
 *
 * Deliberately its OWN module rather than living in gate.ts: gate.ts imports `@/lib/auth/rbac` for
 * `auditedGate`/`recordFor`, and a caller that only needs this (recordAuthEvent's underlying
 * writes) would otherwise drag that whole RBAC import graph (tenant resolution, so the database)
 * along too. Living here avoids loading `@/lib/auth/rbac` for them, and for any test importing
 * them. gate.ts re-exports this for the call sites that already import it from there.
 */
export async function auditBestEffort(action: AuditAction, write: () => Promise<void>): Promise<void> {
  try {
    await write();
  } catch (err) {
    logOpsError(OPS_EVENTS.auditWriteFailed, {
      action,
      error: err instanceof Error ? err.name : "unknown",
    });
  }
}
