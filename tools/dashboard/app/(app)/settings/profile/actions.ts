// SPDX-License-Identifier: Apache-2.0
"use server";
import { revalidatePath } from "next/cache";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getUsersRepo } from "@/lib/tenancy/users-repo";
import { DisplayName } from "@/lib/users/display-name";
import { changePassword, setTotpDisabled } from "@/lib/auth/cognito";
import { readAuthCookie } from "@/lib/auth/cookies";
import { ACCESS_TOKEN_COOKIE } from "@/lib/auth/cookie-names";
import { recordFor, auditBestEffort } from "@/lib/audit/gate";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";

export type ActionResult = { ok: true } | { ok: false; message: string };

/** Set the signed-in user's display name. No role gate: this is your own name. */
export async function updateDisplayName(name: string): Promise<ActionResult> {
  const parsed = DisplayName.safeParse(name);
  if (!parsed.success) {
    return { ok: false, message: "Enter a name of 1 to 80 characters." };
  }
  const ctx = await resolveTenant();
  const users = getUsersRepo();
  const previousName = await users.getName(ctx.userId);
  await users.updateName(ctx.userId, parsed.data);
  // Recorded after the write, not in a transaction: this is the tenant control plane's own
  // write, but the audit insert still must not turn a name that DID save into a reported
  // failure, so it follows the same after-the-effect shape as an AWS-side write (spec 7.3).
  await auditBestEffort(AUDIT_ACTIONS.profileNameChanged, () =>
    recordFor(
      ctx,
      AUDIT_ACTIONS.profileNameChanged,
      "success",
      { type: "user", id: ctx.userId, label: parsed.data },
      { from: previousName },
    ),
  );
  revalidatePath("/settings/profile");
  revalidatePath("/", "layout"); // the rail shows the name
  return { ok: true };
}

/** The pool's minimum. */
const PASSWORD_POLICY = "Use at least 12 characters, with an uppercase letter, a lowercase letter, and a number.";

/** Change the signed-in user's own password. Access-token based, so a stale session
 *  is a real and expected failure here rather than an impossible one. */
export async function changeMyPassword(current: string, next: string): Promise<ActionResult> {
  if (next.length < 12) {
    return { ok: false, message: PASSWORD_POLICY };
  }
  const token = await readAuthCookie(ACCESS_TOKEN_COOKIE);
  if (!token) {
    return { ok: false, message: "Your session has expired. Sign in again, then retry." };
  }
  try {
    await changePassword(token, current, next);
    // The Cognito call already landed by this point, so a failure resolving the tenant context
    // or writing the audit row must not report the password change itself as failed.
    await auditBestEffort(AUDIT_ACTIONS.passwordChanged, async () => {
      const ctx = await resolveTenant();
      await recordFor(ctx, AUDIT_ACTIONS.passwordChanged, "success");
    });
    return { ok: true };
  } catch (e) {
    const name = e instanceof Error ? e.name : "";
    if (name === "NotAuthorizedException") {
      return { ok: false, message: "That current password is not right." };
    }
    if (name === "InvalidPasswordException") {
      return { ok: false, message: PASSWORD_POLICY };
    }
    if (name === "LimitExceededException") {
      return { ok: false, message: "Too many attempts. Wait a few minutes and try again." };
    }
    return { ok: false, message: "Could not change your password. Try again." };
  }
}

/** Turn off the signed-in user's TOTP. The confirm step is in the UI (two-factor.tsx);
 *  this action is the write. */
export async function disableMyTotp(): Promise<ActionResult> {
  const token = await readAuthCookie(ACCESS_TOKEN_COOKIE);
  if (!token) {
    return { ok: false, message: "Your session has expired. Sign in again, then retry." };
  }
  try {
    await setTotpDisabled(token);
    // Same reasoning as changeMyPassword: the Cognito call already succeeded, so an audit
    // failure must not turn a completed disable into a reported failure.
    await auditBestEffort(AUDIT_ACTIONS.mfaDisabled, async () => {
      const ctx = await resolveTenant();
      await recordFor(ctx, AUDIT_ACTIONS.mfaDisabled, "success");
    });
    revalidatePath("/settings/profile");
    return { ok: true };
  } catch {
    return { ok: false, message: "Could not turn off two-factor. Try again." };
  }
}
