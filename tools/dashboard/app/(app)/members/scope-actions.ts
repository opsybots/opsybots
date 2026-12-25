// SPDX-License-Identifier: Apache-2.0
"use server";

import { revalidatePath } from "next/cache";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";
import { auditedGate, recordFor, auditBestEffort } from "@/lib/audit/gate";
import { getMembershipsRepo, makeMembershipsRepo } from "@/lib/tenancy/memberships-repo";
import { makeScopesRepo } from "@/lib/tenancy/scopes-repo";
import { makeAuditRepo } from "@/lib/audit/audit-repo";
import { withTx } from "@/lib/tenancy/db";
import { Forbidden } from "@/lib/auth/errors";
import { applyMemberScope, type ScopeWriteDeps } from "./scope-core";

// ---------------------------------------------------------------------------------------------
// The pure core (D2's enforcement + the tenant-ownership filter) lives in ./scope-core, NOT in
// this "use server" file, specifically so it is not itself registered as a callable server
// action and so this file's audit-gate imports below can be static. See scope-core.ts's doc
// comment on `applyMemberScope` for the full reasoning; do not merge it back in here.
// ---------------------------------------------------------------------------------------------

/**
 * Admin-only. Resolves the tenant through `auditedGate("admin")` (so a non-admin's attempt is
 * recorded as a denial, not merely refused), loads the target membership, runs the pure core
 * imported above, and records `member.scope_changed` with the resulting account ids in the audit
 * detail.
 *
 * Throws rather than returning an ActionResult (unlike its siblings in actions.ts): a hand-posted
 * or otherwise invalid call has nothing sensible to render inline, and the caller (scope-control.tsx)
 * catches and displays it the same way every other control here surfaces a failure.
 *
 * The `write` dependency composes memberships.setScoped and ScopesRepo.replaceForMembership
 * inside ONE `withTx`, alongside the audit row: a reader must never observe scoped=true with
 * stale or missing grants, or scoped=false with grants still attached, and the same atomicity
 * argument spec D2 makes for the admin-promotion path (memberships-repo.ts's writeRole, atomic
 * with its grant clean-up only because its caller runs it inside its own `withTx`) applies here to
 * the write this action performs.
 */
export async function setMemberScope(
  membershipId: string,
  scoped: boolean,
  accountIds: string[],
): Promise<void> {
  const gate = await auditedGate("admin", AUDIT_ACTIONS.memberScopeChanged, {
    type: "membership",
    id: membershipId,
  });
  if (!gate.ok) throw new Forbidden("Managing members requires an admin role.");
  const { ctx } = gate;

  const members = getMembershipsRepo();
  const m = await members.getById(membershipId);
  if (!m || m.tenantId !== ctx.tenantId) throw new Error("Member not found.");

  try {
    await withTx(async (tx) => {
      const scopesRepo = makeScopesRepo({ db: tx });
      const deps: ScopeWriteDeps = {
        resolveAccountUuids: (ids) => scopesRepo.resolveAccountUuids(ctx.tenantId, ids),
        write: async (id, sc, connectedAccountUuids) => {
          await makeMembershipsRepo({ db: tx }).setScoped(id, sc);
          await scopesRepo.replaceForMembership(id, connectedAccountUuids);
        },
      };
      await applyMemberScope(deps, { membershipId, role: m.role }, scoped, accountIds);
      // Read the actual granted set back in the SAME id space (12-digit AWS account ids) the
      // denial branch below records, rather than the connected_accounts uuids `write` above
      // handles internally: one detail key (`accountIds`), one id space.
      const grantedAccountIds = await scopesRepo.listAccountIdsForMembership(membershipId);
      await recordFor(
        ctx,
        AUDIT_ACTIONS.memberScopeChanged,
        "success",
        { type: "membership", id: membershipId, label: m.email },
        { scoped, accountIds: grantedAccountIds },
        makeAuditRepo({ db: tx }),
      );
    });
  } catch (e) {
    if (e instanceof Forbidden) {
      // D2's refusal still deserves an audit trail: this is a caller who cleared auditedGate's
      // own admin check but targeted a membership that is itself an admin.
      await auditBestEffort(AUDIT_ACTIONS.memberScopeChanged, () =>
        recordFor(
          ctx,
          AUDIT_ACTIONS.memberScopeChanged,
          "failed",
          { type: "membership", id: membershipId, label: m.email },
          { reason: "admin_cannot_be_scoped", scoped, accountIds },
        ),
      );
    }
    throw e;
  }

  revalidatePath("/members");
}
