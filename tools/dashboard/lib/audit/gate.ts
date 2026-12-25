// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { assertRole } from "@/lib/auth/rbac";
import { Forbidden } from "@/lib/auth/errors";
import { resolveTenant, type TenantContext } from "@/lib/tenancy/current-tenant";
import { getAuditRepo, type AuditEntry } from "./audit-repo";
import { currentSourceIp } from "./context";
import type { AuditAction, AuditOutcome, TargetRef } from "./actions";
import type { Role } from "@/lib/auth/roles";
import { auditBestEffort } from "./best-effort";

// Re-exported so the existing call sites that import it from here keep working. A caller that
// does NOT otherwise need auditedGate/recordFor (and so does not need @/lib/auth/rbac) should import
// it from "@/lib/audit/best-effort" directly instead, see that module's doc comment for why.
export { auditBestEffort };

export type Gate = { ok: true; ctx: TenantContext } | { ok: false };

export interface GateDeps {
  resolve(): Promise<TenantContext>;
  record(entry: AuditEntry): Promise<void>;
  sourceIp(): Promise<string | null>;
}

function entryFor(
  ctx: TenantContext,
  action: AuditAction,
  outcome: AuditOutcome,
  sourceIp: string | null,
  target?: TargetRef,
  detail: Record<string, unknown> = {},
): AuditEntry {
  return {
    tenantId: ctx.tenantId,
    actorUserId: ctx.userId,
    actorEmail: ctx.email,
    actorRole: ctx.role,
    action,
    outcome,
    targetType: target?.type ?? null,
    targetId: target?.id ?? null,
    targetLabel: target?.label ?? null,
    detail,
    sourceIp,
  };
}

/**
 * Testable core. Resolves the tenant, checks the role, and on Forbidden records ONE denied row
 * before answering not-ok.
 *
 * NoAccessError and every other error propagate untouched: an unresolvable session must fail
 * closed, never be flattened into a benign not-ok. That is the property the old inline
 * `ensureEditor` comment was protecting and it must survive this refactor.
 *
 * A failing audit write must not convert a denial into an allow, so the record is best-effort
 * here. The caller is being refused either way; losing the record is strictly better than
 * throwing a 500 out of a permission check.
 */
export async function auditedGateWith(
  deps: GateDeps,
  min: Role,
  action: AuditAction,
  target?: TargetRef,
): Promise<Gate> {
  const ctx = await deps.resolve();
  try {
    assertRole(ctx.role, min);
  } catch (e) {
    if (!(e instanceof Forbidden)) throw e;
    try {
      await deps.record(entryFor(ctx, action, "denied", await deps.sourceIp(), target));
    } catch {
      // Intentionally swallowed. See the doc comment above.
    }
    return { ok: false };
  }
  return { ok: true, ctx };
}

const liveDeps: GateDeps = {
  resolve: resolveTenant,
  record: (e) => getAuditRepo().record(e),
  sourceIp: currentSourceIp,
};

/** Live binding. Use this in server actions. */
export async function auditedGate(
  min: Role,
  action: AuditAction,
  target?: TargetRef,
): Promise<Gate> {
  return auditedGateWith(liveDeps, min, action, target);
}

/**
 * Record a non-denial outcome for an already-gated caller. Used by action sites after the mutation
 * has either succeeded or been refused by a business rule.
 *
 * `repo` is optional so a DB-only mutation can pass a repo built on its transaction handle
 * (`makeAuditRepo({ db: tx })`) and have the audit row commit or roll back with it (spec section 7.3).
 */
export async function recordFor(
  ctx: TenantContext,
  action: AuditAction,
  outcome: AuditOutcome,
  target?: TargetRef,
  detail: Record<string, unknown> = {},
  repo = getAuditRepo(),
): Promise<void> {
  await repo.record(entryFor(ctx, action, outcome, await currentSourceIp(), target, detail));
}
