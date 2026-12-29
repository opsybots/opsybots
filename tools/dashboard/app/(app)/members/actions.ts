// SPDX-License-Identifier: Apache-2.0
"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getMembershipsRepo, makeMembershipsRepo } from "@/lib/tenancy/memberships-repo";
import { makeScopesRepo } from "@/lib/tenancy/scopes-repo";
import { wouldOrphanAdmins } from "@/lib/people/admin-guard";
import { ROLES } from "@/lib/auth/roles";
import { Forbidden } from "@/lib/auth/errors";
import { auditedGate, recordFor, auditBestEffort } from "@/lib/audit/gate";
import { currentSourceIp } from "@/lib/audit/context";
import { makeAuditRepo } from "@/lib/audit/audit-repo";
import { AUDIT_ACTIONS, type AuditAction, type TargetRef } from "@/lib/audit/actions";
import { getDb, withTx } from "@/lib/tenancy/db";
import type { TenantContext } from "@/lib/tenancy/current-tenant";
import { assertScopeAllowed } from "./scope-core";
import { getCognitoAdmin } from "@/lib/people/cognito-admin";
import { provisionMember, LoginCreateError } from "@/lib/people/provision-member";
import { isInstallAdmin } from "@/lib/install/install-admin";
import { DASHBOARD_SETTING_LABELS } from "@/lib/updates/dashboard-stack";

export type ActionResult = { ok: true; notice?: string } | { ok: false; message: string };

/**
 * Admin gate for every member-management action. Routed through `auditedGate` so a refusal is
 * recorded rather than only returned: a viewer probing an admin action is exactly the signal the
 * audit log exists for (spec section 7.1). `NoAccessError` still propagates from inside the gate,
 * so an unresolvable session fails closed instead of reading as a polite refusal.
 */
async function adminTenant(
  action: AuditAction,
  target?: TargetRef,
): Promise<{ ctx: TenantContext } | ActionResult> {
  const g = await auditedGate("admin", action, target);
  if (!g.ok) return { ok: false, message: "Managing members requires an admin role." };
  return { ctx: g.ctx };
}

export async function changeMemberRole(membershipId: string, role: string): Promise<ActionResult> {
  const gate = await adminTenant(AUDIT_ACTIONS.memberRoleChanged, {
    type: "membership",
    id: membershipId,
  });
  if ("ok" in gate) return gate;
  const { ctx } = gate;
  const parsedRole = z.enum(ROLES).safeParse(role);
  if (!parsedRole.success) return { ok: false, message: "Invalid role." };
  const members = getMembershipsRepo();
  const m = await members.getById(membershipId);
  if (!m || m.tenantId !== ctx.tenantId) return { ok: false, message: "Member not found." };

  // The install admin (spec 4.4), named by the stack's AdminEmail parameter, stays an admin. The
  // next stack update would promote them again anyway, with nothing on the page to say why, so the
  // change is refused here instead.
  if (parsedRole.data !== "admin" && isInstallAdmin(m.email)) {
    await auditBestEffort(AUDIT_ACTIONS.memberRoleChanged, () =>
      recordFor(
        ctx,
        AUDIT_ACTIONS.memberRoleChanged,
        "failed",
        { type: "membership", id: membershipId, label: m.email },
        { reason: "install_admin", from: m.role, to: parsedRole.data },
      ),
    );
    return {
      ok: false,
      message: `${m.email} is the install admin, set by ${DASHBOARD_SETTING_LABELS.AdminEmail} on the dashboard's stack, so they stay an admin. To change the install admin, update that setting.`,
    };
  }

  if (
    wouldOrphanAdmins({
      adminCount: await members.countAdmins(ctx.tenantId),
      targetIsAdmin: m.role === "admin",
      staysAdmin: parsedRole.data === "admin",
    })
  ) {
    await auditBestEffort(AUDIT_ACTIONS.memberRoleChanged, () =>
      recordFor(
        ctx,
        AUDIT_ACTIONS.memberRoleChanged,
        "failed",
        { type: "membership", id: membershipId, label: m.email },
        { reason: "last_admin", from: m.role, to: parsedRole.data },
      ),
    );
    return { ok: false, message: "Can't demote the last admin. Promote someone else first." };
  }
  await withTx(async (tx) => {
    // writeRole opens no transaction of its own: this callback is already inside one, and Aurora
    // DSQL rejects a nested one outright.
    await makeMembershipsRepo({ db: tx }).writeRole(membershipId, parsedRole.data);
    await makeAuditRepo({ db: tx }).record({
      tenantId: ctx.tenantId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      action: AUDIT_ACTIONS.memberRoleChanged,
      outcome: "success",
      targetType: "membership",
      targetId: membershipId,
      targetLabel: m.email,
      detail: { from: m.role, to: parsedRole.data },
      sourceIp: await currentSourceIp(),
    });
  });
  revalidatePath("/members");
  return { ok: true };
}

const AddMemberInput = z.object({
  email: z.string().trim().toLowerCase().email("Enter a valid email."),
  role: z.enum(ROLES),
  // Optional, so an unscoped Add needs no scope fields at all.
  scoped: z.boolean().optional().default(false),
  scopeAccountIds: z.array(z.string()).optional().default([]),
});

/**
 * Thrown inside addMember's transaction to roll back an Add that would demote an existing admin.
 * Add member upserts, so without this an Add of the only admin's address as a viewer would leave
 * the organization with no admin. Demotion goes through changeMemberRole, which carries the
 * last-admin guard and the install-admin protection.
 */
class AddWouldDemoteAdmin extends Error {}

/**
 * Create a teammate's login and membership directly (spec 4.5). Cognito emails them a temporary
 * password, which works in a new AWS account with no SES set up. The customer pool keeps SignUp
 * closed, so a teammate cannot sign themselves up.
 *
 * Also the recovery for a Remove that stopped half way (removeMember): adding the same
 * email again gives a member who kept their membership a login again.
 *
 * Records member.added on every Add that commits, including one that only restored a login or
 * changed an existing member's role or scope. The detail says which (membershipCreated,
 * loginCreated, previousRole), so the one event name stays true of every Add.
 */
export async function addMember(raw: unknown): Promise<ActionResult> {
  // No target on the gate: the address is still unvalidated at this point.
  const gate = await adminTenant(AUDIT_ACTIONS.memberAdded);
  if ("ok" in gate) return gate;
  const { ctx } = gate;
  const parsed = AddMemberInput.safeParse(raw);
  if (!parsed.success) return { ok: false, message: parsed.error.issues[0]?.message ?? "Invalid input." };
  const { email, role, scoped, scopeAccountIds } = parsed.data;

  // D2, refused before any login exists. provisionMember enforces it again on its own.
  try {
    assertScopeAllowed(role, scoped);
  } catch (e) {
    if (e instanceof Forbidden) return { ok: false, message: e.message };
    throw e;
  }

  // A refusal past the gate is a failed attempt, not a denial (the caller WAS an admin). The
  // address rides in detail because there may be no membership id to point at. errorName carries
  // the SDK error's NAME when the refusal came from one (never already_admin, which has no error).
  const failed = async (reason: string, message: string, errorName?: string): Promise<ActionResult> => {
    await auditBestEffort(AUDIT_ACTIONS.memberAdded, () =>
      recordFor(ctx, AUDIT_ACTIONS.memberAdded, "failed", undefined, {
        reason,
        email,
        role,
        ...(errorName ? { errorName } : {}),
      }),
    );
    return { ok: false, message };
  };

  // D2's refusal rule (spec 4.5): refuse a demotion BEFORE any Cognito call, so a refused Add
  // creates no login and emails no temporary password. This pre-check reads the tenant's current
  // members; the in-transaction AddWouldDemoteAdmin check below is the authoritative guard for a
  // race between this read and the write.
  const currentMembers = await getMembershipsRepo().listForTenant(ctx.tenantId);
  const currentMember = currentMembers.find((m) => m.email.toLowerCase() === email);
  if (currentMember?.role === "admin" && role !== "admin") {
    return failed(
      "already_admin",
      `${email} is already an admin. To change their role, use the role menu in the member list.`,
    );
  }

  // Outside the try: a missing COGNITO_* variable is a deployment error and should fail loudly,
  // not read as a failed Add.
  const db = getDb();
  const cognito = getCognitoAdmin();
  const sourceIp = await currentSourceIp();
  try {
    const provisioned = await provisionMember(
      {
        db,
        cognito,
        onWritten: async (tx, result) => {
          if (result.previousRole === "admin" && role !== "admin") throw new AddWouldDemoteAdmin();
          // Read back in 12-digit account ids, as setMemberScope records them: what was actually
          // granted, after any id this tenant does not own was dropped.
          const accountIds = scoped
            ? await makeScopesRepo({ db: tx }).listAccountIdsForMembership(result.membershipId)
            : [];
          await makeAuditRepo({ db: tx }).record({
            tenantId: ctx.tenantId,
            actorUserId: ctx.userId,
            actorEmail: ctx.email,
            actorRole: ctx.role,
            action: AUDIT_ACTIONS.memberAdded,
            outcome: "success",
            targetType: "membership",
            targetId: result.membershipId,
            targetLabel: email,
            detail: {
              role,
              scoped,
              accountIds,
              loginCreated: result.loginCreated,
              membershipCreated: result.membershipCreated,
              previousRole: result.previousRole,
            },
            sourceIp,
          });
        },
      },
      { tenantId: ctx.tenantId, email, role, scopeAccountIds: scoped ? scopeAccountIds : null },
    );
    // A server-composed notice, since "Added X" overclaims when the Add only changed an existing
    // member's role or scope.
    const notice = provisioned.membershipCreated
      ? provisioned.loginCreated
        ? `Added ${email}. Amazon Cognito emailed them a temporary password.`
        : `Added ${email}. They already had a login, so no email was sent.`
      : `Updated ${email}'s role and account access.`;
    revalidatePath("/members");
    return { ok: true, notice };
  } catch (e) {
    if (e instanceof AddWouldDemoteAdmin) {
      return failed(
        "already_admin",
        `${email} is already an admin. To change their role, use the role menu in the member list.`,
      );
    }
    if (e instanceof LoginCreateError) {
      const name = e.cause instanceof Error ? e.cause.name : "unknown";
      return failed(
        "login_failed",
        name === "InvalidParameterException"
          ? `Amazon Cognito did not accept ${email} as an email address.`
          : `Couldn't create a login for ${email} in Amazon Cognito, so nothing was saved. Try again.`,
        name,
      );
    }
    // Anything else failed inside the transaction, which rolled back. The login exists now, so the
    // next Add finds it (UsernameExists) and only has the rows left to write.
    return failed(
      "membership_write_failed",
      `The login for ${email} is ready, but saving the membership failed. Select Add member again with the same email to finish.`,
      e instanceof Error ? e.name : "unknown",
    );
  }
}

/** Cognito has no login for this member, which a Remove that stopped half way leaves behind. */
const noLoginMessage = (m: { email: string; role: string }) =>
  `${m.email} has no login. Add them again with the same email and their current role, ${m.role}, to create one.`;

/**
 * Email a member a new temporary password (spec 4.5). Cognito accepts this only while the login is
 * FORCE_CHANGE_PASSWORD, so /members offers it only beside members shown as "Waiting for sign-in".
 * It also recovers a temporary password that expired (after the pool's temporary-password
 * validity, 7 days by default) before it was used.
 */
export async function resendLogin(membershipId: string): Promise<ActionResult> {
  const gate = await adminTenant(AUDIT_ACTIONS.memberLoginResent, {
    type: "membership",
    id: membershipId,
  });
  if ("ok" in gate) return gate;
  const { ctx } = gate;
  const m = await getMembershipsRepo().getById(membershipId);
  if (!m || m.tenantId !== ctx.tenantId) return { ok: false, message: "Member not found." };
  const target: TargetRef = { type: "membership", id: membershipId, label: m.email };

  const cognito = getCognitoAdmin();
  try {
    await cognito.resendLogin(m.email);
  } catch (e) {
    const errorName = e instanceof Error ? e.name : "unknown";
    const [reason, message]: [string, string] =
      errorName === "UnsupportedUserStateException"
        ? ["already_signed_in", `${m.email} has already signed in, so there is no temporary password to resend.`]
        : errorName === "UserNotFoundException"
          ? ["no_login", noLoginMessage(m)]
          : ["cognito_error", `Couldn't resend the email to ${m.email}. Try again.`];
    await auditBestEffort(AUDIT_ACTIONS.memberLoginResent, () =>
      recordFor(ctx, AUDIT_ACTIONS.memberLoginResent, "failed", target, { reason, errorName }),
    );
    return { ok: false, message };
  }
  // After the effect: the email has gone, so a failed audit write must not report the resend as
  // failed (lib/audit/best-effort.ts).
  await auditBestEffort(AUDIT_ACTIONS.memberLoginResent, () =>
    recordFor(ctx, AUDIT_ACTIONS.memberLoginResent, "success", target),
  );
  revalidatePath("/members");
  return { ok: true };
}

/**
 * Give a member who forgot their password a way back in: their sign-ins end, the old password stops
 * working, and Amazon Cognito emails them a temporary one. Nobody else ever sees a password, the
 * admin included, so an admin cannot use this to sign in as someone. Their second factor stays.
 *
 * The order is what makes every failure finishable from the page:
 *
 *   1. End their sign-ins. If this fails, nothing has changed.
 *   2. Replace the password. If this fails, they are signed out, and Reset works again.
 *   3. Email the temporary one, exactly as Resend does. If this fails, the row offers Resend.
 *
 * Ending the sign-ins last would leave them open with no Reset to press again, because a member
 * waiting to sign in is offered only Resend.
 *
 * Any admin may reset anyone but themselves, the install admin included: unlike Remove and a
 * demotion, a reset changes nothing the next stack update would put back.
 */
export async function resetPassword(membershipId: string): Promise<ActionResult> {
  const gate = await adminTenant(AUDIT_ACTIONS.memberPasswordReset, {
    type: "membership",
    id: membershipId,
  });
  if ("ok" in gate) return gate;
  const { ctx } = gate;
  const m = await getMembershipsRepo().getById(membershipId);
  if (!m || m.tenantId !== ctx.tenantId) return { ok: false, message: "Member not found." };
  const target: TargetRef = { type: "membership", id: membershipId, label: m.email };
  const refuse = async (detail: Record<string, unknown>, message: string): Promise<ActionResult> => {
    await auditBestEffort(AUDIT_ACTIONS.memberPasswordReset, () =>
      recordFor(ctx, AUDIT_ACTIONS.memberPasswordReset, "failed", target, detail),
    );
    return { ok: false, message };
  };

  if (m.userId === ctx.userId) {
    return refuse({ reason: "self" }, "To change your own password, open Settings, then Profile.");
  }

  const cognito = getCognitoAdmin();
  let step: "end_sign_ins" | "replace_password" | "send_email" = "end_sign_ins";
  try {
    await cognito.endSignIns(m.email);
    step = "replace_password";
    await cognito.replacePassword(m.email);
    step = "send_email";
    await cognito.resendLogin(m.email);
  } catch (e) {
    const errorName = e instanceof Error ? e.name : "unknown";
    const signedOut = step === "replace_password";
    const [reason, message]: [string, string] =
      errorName === "UserNotFoundException"
        ? ["no_login", noLoginMessage(m)]
        : step === "send_email"
          ? [
              "cognito_error",
              `The old password for ${m.email} no longer works, but the email with a temporary one wasn't sent. Select Resend next to their name.`,
            ]
          : errorName === "AccessDeniedException"
            ? [
                "access_denied",
                `AWS doesn't allow this dashboard to reset passwords. If its stack sets ${DASHBOARD_SETTING_LABELS.PermissionsBoundaryArn}, that policy must allow cognito-idp:AdminUserGlobalSignOut and cognito-idp:AdminSetUserPassword.` +
                  (signedOut ? ` ${m.email} was signed out, but their password is unchanged.` : ""),
              ]
            : [
                "cognito_error",
                signedOut
                  ? `${m.email} was signed out, but their password couldn't be reset. Try again.`
                  : `Couldn't reset the password for ${m.email}. Try again.`,
              ];
    // The password may already be replaced, so the row must show Resend without a reload.
    revalidatePath("/members");
    return refuse({ reason, step, errorName }, message);
  }
  // After the effect, as in resendLogin: a failed audit write must not report the reset as failed.
  await auditBestEffort(AUDIT_ACTIONS.memberPasswordReset, () =>
    recordFor(ctx, AUDIT_ACTIONS.memberPasswordReset, "success", target),
  );
  revalidatePath("/members");
  return {
    ok: true,
    notice: `Amazon Cognito emailed ${m.email} a temporary password. Their old one no longer works.`,
  };
}

type RemoveOutcome = "removed" | "already_removed" | "last_admin";

/**
 * Remove (spec 4.5). In a single-organization install a login exists only for this organization,
 * so Remove deletes the Cognito login as well as the membership, in this order, so that every
 * failure can be retried from the page:
 *
 *   1. Guards against freshly loaded state: yourself, the install admin, the last admin.
 *   2. AdminDeleteUser. A login that is already gone counts as done (deleteLogin returns
 *      deleted: false), which is what lets a second Remove finish a first that failed at step 3.
 *   3. The membership delete and its audit row in one withTx, which re-checks the last-admin
 *      guard.
 *
 * If step 2 fails, nothing has changed. If step 3 fails, the person can no longer sign in and
 * still appears in the list, and Remove again completes it. If step 3's re-check refuses (another
 * admin was removed in between), they keep the membership without a login, and Add member with
 * the same email gives them one again.
 *
 * The users row is kept, so the activity log's rows about this person keep their actor, and a
 * later Add member reuses it (lib/people/provision-member.ts).
 *
 * The re-check narrows the race between two admins removing each other at the same instant; it does
 * not close it, because DSQL detects conflicting writes to the same row and those are two rows. An
 * organization still always keeps an admin: every install sets OPSYBOTS_INSTALL_ADMIN_EMAIL, and
 * that admin can be neither removed nor demoted here (spec 4.4).
 */
export async function removeMember(membershipId: string): Promise<ActionResult> {
  const gate = await adminTenant(AUDIT_ACTIONS.memberRemoved, {
    type: "membership",
    id: membershipId,
  });
  if ("ok" in gate) return gate;
  const { ctx } = gate;
  const members = getMembershipsRepo();
  const m = await members.getById(membershipId);
  if (!m || m.tenantId !== ctx.tenantId) return { ok: false, message: "Member not found." };
  const target: TargetRef = { type: "membership", id: membershipId, label: m.email };
  // errorName carries the SDK/db error's NAME when the refusal came from one; the three guard
  // refusals below (self, install_admin, last_admin) have no error to carry.
  const refuse = async (reason: string, message: string, errorName?: string): Promise<ActionResult> => {
    await auditBestEffort(AUDIT_ACTIONS.memberRemoved, () =>
      recordFor(ctx, AUDIT_ACTIONS.memberRemoved, "failed", target, {
        reason,
        ...(errorName ? { errorName } : {}),
      }),
    );
    return { ok: false, message };
  };

  // Removing yourself would delete the login you are signed in with, part way through this request.
  if (m.userId === ctx.userId) {
    return refuse("self", "You can't remove yourself. Ask another admin to remove you.");
  }
  if (isInstallAdmin(m.email)) {
    return refuse(
      "install_admin",
      `${m.email} is the install admin, set by ${DASHBOARD_SETTING_LABELS.AdminEmail} on the dashboard's stack. To change the install admin, update that setting.`,
    );
  }
  if (
    wouldOrphanAdmins({
      adminCount: await members.countAdmins(ctx.tenantId),
      targetIsAdmin: m.role === "admin",
      staysAdmin: false,
    })
  ) {
    return refuse("last_admin", "Can't remove the last admin. Promote someone else first.");
  }

  const cognito = getCognitoAdmin();
  let deleteLoginError: unknown;
  const deletion = await cognito.deleteLogin(m.email).catch((e: unknown) => {
    deleteLoginError = e;
    return null;
  });
  if (!deletion) {
    return refuse(
      "login_delete_failed",
      `Couldn't delete the login for ${m.email} in Amazon Cognito, so nothing changed. Try again.`,
      deleteLoginError instanceof Error ? deleteLoginError.name : "unknown",
    );
  }

  let txError: unknown;
  const outcome = await withTx(async (tx): Promise<RemoveOutcome> => {
    const txMembers = makeMembershipsRepo({ db: tx });
    const fresh = await txMembers.getById(membershipId);
    // Removed concurrently: the end state is what was asked for, and that remover recorded it.
    if (!fresh) return "already_removed";
    if (
      wouldOrphanAdmins({
        adminCount: await txMembers.countAdmins(ctx.tenantId),
        targetIsAdmin: fresh.role === "admin",
        staysAdmin: false,
      })
    ) {
      return "last_admin";
    }
    await txMembers.remove(membershipId);
    await makeAuditRepo({ db: tx }).record({
      tenantId: ctx.tenantId,
      actorUserId: ctx.userId,
      actorEmail: ctx.email,
      actorRole: ctx.role,
      action: AUDIT_ACTIONS.memberRemoved,
      outcome: "success",
      targetType: "membership",
      targetId: membershipId,
      // Frozen at write time: the membership row is gone once this commits.
      targetLabel: m.email,
      detail: { removedRole: fresh.role, loginDeleted: deletion.deleted },
      sourceIp: await currentSourceIp(),
    });
    return "removed";
  }).catch((e: unknown) => {
    txError = e;
    return null;
  });

  if (outcome === null) {
    return refuse(
      "membership_delete_failed",
      `The login for ${m.email} was deleted, but removing their membership failed. Select Remove again to finish.`,
      txError instanceof Error ? txError.name : "unknown",
    );
  }
  if (outcome === "last_admin") {
    return refuse(
      "last_admin_after_login_deleted",
      `The login for ${m.email} was deleted, but they are now the last admin, so their membership was kept. Promote someone else first, or add them again as an admin with the same email to give them a new login.`,
    );
  }
  revalidatePath("/members");
  return { ok: true };
}
