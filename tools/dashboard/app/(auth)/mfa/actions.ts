// SPDX-License-Identifier: Apache-2.0
"use server";

import QRCode from "qrcode";
import { associateSoftwareToken, verifySoftwareToken, setTotpPreferred } from "@/lib/auth/cognito";
import { readAuthCookie } from "@/lib/auth/cookies";
import { ACCESS_TOKEN_COOKIE } from "@/lib/auth/cookie-names";
import { getSession } from "@/lib/auth/session";
import { recordAuthEvent, liveAuthEventDeps } from "@/lib/audit/auth-events";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";
import { logOpsError, logSystemError, OPS_EVENTS } from "@/lib/observability/ops-event";
import { UserFacingError, userFacingErrorMessage } from "@/lib/auth/user-facing-error";

const ISSUER = "OpsyBots";
/** Marks a login_failure from MFA setup, the step of a first sign-in that enrolls the authenticator. */
const MFA_SETUP = { step: "mfa_setup" };

async function accessToken(): Promise<string> {
  const t = await readAuthCookie(ACCESS_TOKEN_COOKIE);
  if (!t) throw new UserFacingError("not authenticated");
  return t;
}

export type BeginResult = { secret: string; qrDataUrl: string } | { error: string };

/** Begin enrollment: returns the TOTP secret + a scannable QR (otpauth) image, or an error.
 *  The QR is rendered server-side so the secret never leaves our trust boundary. */
export async function beginEnrollAction(): Promise<BeginResult> {
  try {
    const token = await accessToken();
    const { secret } = await associateSoftwareToken(token);
    const account = (await getSession())?.email ?? "account";
    const otpauth =
      `otpauth://totp/${encodeURIComponent(`${ISSUER}:${account}`)}` +
      `?secret=${secret}&issuer=${encodeURIComponent(ISSUER)}`;
    const qrDataUrl = await QRCode.toDataURL(otpauth, { margin: 1, width: 200 });
    return { secret, qrDataUrl };
  } catch (err) {
    // The page shows only the user's own mistakes, so log the rest (#653).
    logSystemError(OPS_EVENTS.loginFailure, err, MFA_SETUP);
    return { error: userFacingErrorMessage(err, "Could not start MFA setup.") };
  }
}

export type EnrollResult = { status: "ok" } | { status: "error"; message: string };

/** Confirm the first TOTP code, then mark TOTP as the preferred MFA. */
export async function confirmEnrollAction(
  _prev: EnrollResult | null,
  formData: FormData,
): Promise<EnrollResult> {
  // VerifySoftwareToken takes exactly six digits, and anything else comes back as an
  // InvalidParameterException, which the page would show as a system failure. Spaces are a typing
  // habit, so they are dropped first.
  const code = String(formData.get("code") ?? "").replace(/\s+/g, "");
  if (!/^\d{6}$/.test(code)) {
    return { status: "error", message: "Enter the 6-digit code from your authenticator." };
  }
  try {
    const token = await accessToken();
    await verifySoftwareToken(token, code);
    await setTotpPreferred(token);
    const email = (await getSession())?.email;
    if (email) {
      await recordAuthEvent(liveAuthEventDeps, {
        email,
        action: AUDIT_ACTIONS.mfaEnrolled,
        outcome: "success",
      });
    } else {
      // setTotpPreferred has already landed by this point, so the enrollment genuinely
      // happened; only the identity needed to attribute it is missing (an absent or
      // unverifiable id-token cookie, which getSession() turns into null rather than a throw).
      // Every other after-effect site in this codebase emits auditWriteFailed on a lost record;
      // this is the one gap that would otherwise be invisible, so mark it the same way.
      logOpsError(OPS_EVENTS.auditWriteFailed, { action: AUDIT_ACTIONS.mfaEnrolled });
    }
    return { status: "ok" };
  } catch (err) {
    logSystemError(OPS_EVENTS.loginFailure, err, MFA_SETUP);
    return { status: "error", message: userFacingErrorMessage(err, "Verification failed.") };
  }
}
