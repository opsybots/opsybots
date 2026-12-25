// SPDX-License-Identifier: Apache-2.0
"use server";

import { redirect } from "next/navigation";
import { decodeJwt } from "jose";
import { signIn, completeNewPassword, submitMfaCode, type SignInResult } from "@/lib/auth/cognito";
import { setAuthCookies } from "@/lib/auth/cookies";
import { verifyIdToken } from "@/lib/auth/verify";
import { safeNext } from "@/lib/auth/safe-next";
import { logSystemError, OPS_EVENTS } from "@/lib/observability/ops-event";
import { recordAuthEvent, liveAuthEventDeps } from "@/lib/audit/auth-events";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";
import { userFacingErrorMessage } from "@/lib/auth/user-facing-error";
import { enforceSigninActionLimit } from "@/lib/auth/signin-rate-limit-action";

/** The in-app throttle result shape useActionState renders; the edge/proxy returns a 429 instead. */
const TOO_MANY_ATTEMPTS_MESSAGE = "Too many attempts. Wait a few minutes and try again.";

/**
 * Persist tokens on a successful result, else pass the challenge/error back to the UI.
 *
 * The token is checked first, with the check every page makes. Cognito also signs in a person whose
 * email is not verified, and cookies the pages refuse would send the browser in circles between the
 * page and /api/auth/refresh, which renews the same refused session.
 *
 * On success the caller then redirects. That redirect deliberately happens in the action
 * rather than in a client effect: the cookies set here ride the same response as the
 * redirect, which was verified against this Next version before the flow was changed.
 */
async function finish(result: SignInResult): Promise<SignInResult> {
  if (result.status !== "ok") return result;
  try {
    await verifyIdToken(result.tokens.idToken);
  } catch (err) {
    // logSystemError drops an email that is not verified, and logs a check that could not run.
    logSystemError(OPS_EVENTS.loginFailure, err);
    return { status: "error", message: userFacingErrorMessage(err, "Sign-in failed.") };
  }
  await setAuthCookies(result.tokens);
  return result;
}

/**
 * Who to record the event under: the person Cognito signed in, when it signed somebody in. The username
 * is a form field, and Cognito accepts more than one name for a person. The token came straight from
 * Cognito in this request, so its claims are read without checking its signature again.
 */
function signedInAs(result: SignInResult, typed: string): string {
  if (result.status !== "ok") return typed;
  try {
    const { email } = decodeJwt(result.tokens.idToken);
    return typeof email === "string" && email ? email : typed;
  } catch {
    return typed;
  }
}

/**
 * Record how the sign-in ended. "mfa" and "new_password_required" are mid-flow challenges, neither a
 * session nor a failure, so they record nothing.
 */
async function recordOutcome(result: SignInResult, typed: string): Promise<void> {
  if (result.status !== "ok" && result.status !== "error") return;
  const ok = result.status === "ok";
  await recordAuthEvent(liveAuthEventDeps, {
    email: signedInAs(result, typed),
    action: ok ? AUDIT_ACTIONS.loginSucceeded : AUDIT_ACTIONS.loginFailed,
    outcome: ok ? "success" : "failed",
  });
}

/**
 * Navigate to the post-login destination when sign-in succeeded.
 *
 * MUST be called OUTSIDE the try/catch that wraps the Cognito call. `redirect()` signals
 * by THROWING `NEXT_REDIRECT`, and those catch blocks convert any throw into
 * `{status:"error"}`; calling it inside one would swallow the navigation and show a bogus
 * "sign-in failed" to a user who is, in fact, signed in and holding valid cookies.
 */
function redirectOnSuccess(result: SignInResult, next: FormDataEntryValue | null): void {
  if (result.status === "ok") redirect(safeNext(next));
}

export async function signInAction(_prev: SignInResult | null, formData: FormData): Promise<SignInResult> {
  const username = String(formData.get("email") ?? "").trim();
  const password = String(formData.get("password") ?? "");
  if (!username || !password) return { status: "error", message: "Email and password are required." };
  if (!(await enforceSigninActionLimit()).allowed) {
    return { status: "error", message: TOO_MANY_ATTEMPTS_MESSAGE };
  }

  let result: SignInResult;
  try {
    result = await finish(await signIn(username, password));
  } catch (err) {
    // A wrong password is an expected user error (Cognito throws NotAuthorizedException up
    // through signIn); logSystemError drops those and marks only genuine system failures.
    logSystemError(OPS_EVENTS.loginFailure, err);
    await recordAuthEvent(liveAuthEventDeps, {
      email: username,
      action: AUDIT_ACTIONS.loginFailed,
      outcome: "failed",
    });
    return { status: "error", message: userFacingErrorMessage(err, "Sign-in failed.") };
  }
  await recordOutcome(result, username);
  redirectOnSuccess(result, formData.get("next"));
  return result;
}

export async function completeNewPasswordAction(
  _prev: SignInResult | null,
  formData: FormData,
): Promise<SignInResult> {
  const username = String(formData.get("username") ?? "");
  const session = String(formData.get("session") ?? "");
  const newPassword = String(formData.get("newPassword") ?? "");
  if (!username || !session || !newPassword) {
    return { status: "error", message: "A new password is required." };
  }
  if (!(await enforceSigninActionLimit()).allowed) {
    return { status: "error", message: TOO_MANY_ATTEMPTS_MESSAGE };
  }

  let result: SignInResult;
  try {
    result = await finish(await completeNewPassword(username, session, newPassword));
  } catch (err) {
    // Same as signInAction: a refused password is the user's (logSystemError drops it); anything
    // else is a failure nothing recorded before #653.
    logSystemError(OPS_EVENTS.loginFailure, err);
    return { status: "error", message: userFacingErrorMessage(err, "Password change failed.") };
  }
  // Reaching here means Cognito accepted the new password, whether or not a further challenge
  // (e.g. MFA) follows: the change itself already happened, which is what this event describes.
  await recordAuthEvent(liveAuthEventDeps, {
    email: signedInAs(result, username),
    action: AUDIT_ACTIONS.passwordChanged,
    outcome: "success",
  });
  // A FORCE_CHANGE_PASSWORD first sign-in that completes here (no further challenge) is a
  // genuine login too, and finish() has already set cookies by this point. Both rows are true
  // and neither substitutes for the other: passwordChanged says the credential changed,
  // loginSucceeded says the session was established.
  await recordOutcome(result, username);
  redirectOnSuccess(result, formData.get("next"));
  return result;
}

export async function submitMfaAction(
  _prev: SignInResult | null,
  formData: FormData,
): Promise<SignInResult> {
  const username = String(formData.get("username") ?? "");
  const session = String(formData.get("session") ?? "");
  const code = String(formData.get("code") ?? "");
  if (!username || !session || !code) {
    return { status: "error", message: "An authenticator code is required." };
  }
  if (!(await enforceSigninActionLimit()).allowed) {
    return { status: "error", message: TOO_MANY_ATTEMPTS_MESSAGE };
  }

  let result: SignInResult;
  try {
    result = await finish(await submitMfaCode(username, session, code));
  } catch (err) {
    // An invalid/expired code is an expected user error here, same shape as signInAction's
    // wrong-password catch: the sign-in attempt failed, so it is a login failure, not a
    // separate MFA-specific event. logSystemError drops the bad code itself and marks only a
    // genuine system failure (#653).
    logSystemError(OPS_EVENTS.loginFailure, err);
    await recordAuthEvent(liveAuthEventDeps, {
      email: username,
      action: AUDIT_ACTIONS.loginFailed,
      outcome: "failed",
    });
    return { status: "error", message: userFacingErrorMessage(err, "Invalid code.") };
  }
  await recordOutcome(result, username);
  redirectOnSuccess(result, formData.get("next"));
  return result;
}
