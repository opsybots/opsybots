// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const signIn = vi.fn();
const completeNewPassword = vi.fn();
const submitMfaCode = vi.fn();
const setAuthCookies = vi.fn();
const redirect = vi.fn();
// Rest-typed so assertions below can index into mock.calls.
const recordAuthEvent = vi.fn(async (..._args: unknown[]) => undefined);

vi.mock("@/lib/auth/cognito", () => ({
  signIn: (...a: unknown[]) => signIn(...a),
  completeNewPassword: (...a: unknown[]) => completeNewPassword(...a),
  submitMfaCode: (...a: unknown[]) => submitMfaCode(...a),
}));
vi.mock("@/lib/auth/cookies", () => ({
  setAuthCookies: (...a: unknown[]) => setAuthCookies(...a),
}));
// The real check is lib/auth/verify.test.ts's. Here it says whether the dashboard would accept the token.
const verifyIdToken = vi.fn(async (..._a: unknown[]) => ({ sub: "u-1", email: "a@b.com" }));
vi.mock("@/lib/auth/verify", () => ({
  verifyIdToken: (...a: unknown[]) => verifyIdToken(...a),
}));
vi.mock("next/navigation", () => ({
  redirect: (...a: unknown[]) => redirect(...a),
}));
// Spread the real module so OPS_EVENTS keeps its real keys; a wholesale replacement would
// make the action throw from inside its own catch on the error paths below.
vi.mock("@/lib/observability/ops-event", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/observability/ops-event")>()),
  logSystemError: vi.fn(),
}));
// recordAuthEvent has its own unit tests (auth-events.test.ts); here it is stubbed so these
// stay unit tests over signInAction/completeNewPasswordAction's own control flow, and so a call
// to it never reaches the real getDb() (no DATABASE_URL in this test env).
vi.mock("@/lib/audit/auth-events", () => ({
  recordAuthEvent: (...a: unknown[]) => recordAuthEvent(...a),
  liveAuthEventDeps: {},
}));
const enforceSigninActionLimit = vi.fn(async (..._a: unknown[]) => ({ allowed: true }));
vi.mock("@/lib/auth/signin-rate-limit-action", () => ({
  enforceSigninActionLimit: (...a: unknown[]) => enforceSigninActionLimit(...a),
}));

import { signInAction, completeNewPasswordAction, submitMfaAction } from "./actions";
import { SecretUnavailableError } from "@/lib/secrets";
import { SERVICE_UNAVAILABLE_MESSAGE, UserFacingError } from "@/lib/auth/user-facing-error";
import { logSystemError, OPS_EVENTS } from "@/lib/observability/ops-event";

/** An ID token as Cognito returns it. Only its claims are read here, so the signature is a stand-in. */
const idToken = (claims: object) =>
  ["e30", Buffer.from(JSON.stringify(claims)).toString("base64url"), "sig"].join(".");
const TOKENS = { idToken: idToken({ email: "a@b.com" }), accessToken: "access", refreshToken: "refresh" };

/** Stand in for next/navigation's redirect, which signals by THROWING NEXT_REDIRECT. */
function throwingRedirect(url: string): never {
  throw Object.assign(new Error("NEXT_REDIRECT"), { digest: `NEXT_REDIRECT;push;${url}` });
}

function fd(entries: Record<string, string>): FormData {
  const f = new FormData();
  for (const [k, v] of Object.entries(entries)) f.append(k, v);
  return f;
}

/**
 * What every Cognito call that sends a SECRET_HASH rejects with when the web Lambda cannot read
 * COGNITO_CLIENT_SECRET_ARN (serverless Phase 3, spec 5.4 item 1). Its message names the secret and
 * its ARN variable, so a login page that rendered it would name configuration to the internet.
 */
function secretUnavailable(): SecretUnavailableError {
  return new SecretUnavailableError(
    "COGNITO_CLIENT_SECRET",
    "reading COGNITO_CLIENT_SECRET_ARN from Secrets Manager failed",
  );
}

/** An error shaped as the Cognito SDK throws it: its NAME is the exception, which is what the page's
 *  allowlist reads (#653). A plain `new Error(...)` is not what Cognito throws. */
function cognitoError(name: string, message: string): Error {
  return Object.assign(new Error(message), { name });
}

/** What lib/auth/cognito.ts throws when either variable is missing (#653). */
function configMissing(): Error {
  return new Error("COGNITO_REGION / COGNITO_CLIENT_ID are required");
}

function expectNoConfiguration(result: unknown): void {
  expect(result).toEqual({ status: "error", message: SERVICE_UNAVAILABLE_MESSAGE });
  const { message } = result as { message: string };
  expect(message).not.toContain("COGNITO");
  expect(message).not.toContain("_ID");
}

function expectGenericMessage(result: unknown): void {
  expect(result).toEqual({ status: "error", message: SERVICE_UNAVAILABLE_MESSAGE });
  const { message } = result as { message: string };
  expect(message).not.toContain("COGNITO");
  expect(message).not.toContain("_ARN");
}

beforeEach(() => {
  vi.clearAllMocks();
  redirect.mockImplementation(throwingRedirect);
});

describe("signInAction", () => {
  it("sets cookies and redirects to the requested destination on success", async () => {
    signIn.mockResolvedValue({ status: "ok", tokens: TOKENS });
    await expect(
      signInAction(null, fd({ email: "a@b.com", password: "pw", next: "/findings" })),
    ).rejects.toMatchObject({ digest: "NEXT_REDIRECT;push;/findings" });
    expect(setAuthCookies).toHaveBeenCalledWith(TOKENS);
    expect(recordAuthEvent).toHaveBeenCalledTimes(1);
    expect(recordAuthEvent.mock.calls[0]![1]).toMatchObject({
      email: "a@b.com",
      action: "auth.login_succeeded",
      outcome: "success",
    });
  });

  /**
   * The regression guard for this whole change. redirect() throws NEXT_REDIRECT, and the
   * action wraps its Cognito call in a try/catch that converts throws into {status:"error"}.
   * If the redirect is ever moved back inside that try, this test fails: the call would
   * RESOLVE to an error result instead of rejecting, telling a successfully signed-in user
   * that sign-in failed.
   */
  it("lets the redirect escape rather than converting it into an error result", async () => {
    signIn.mockResolvedValue({ status: "ok", tokens: TOKENS });
    // Capture the settled outcome either way, so a regression reports what actually happened
    // (a resolved {status:"error"}) rather than just "expected reject".
    const outcome = await signInAction(null, fd({ email: "a@b.com", password: "pw", next: "/" }))
      .then((value) => ({ kind: "resolved" as const, value }))
      .catch((err: unknown) => ({ kind: "rejected" as const, err }));
    expect(outcome).toMatchObject({ kind: "rejected", err: { digest: "NEXT_REDIRECT;push;/" } });
  });

  it("sanitises an off-site next instead of redirecting to it", async () => {
    signIn.mockResolvedValue({ status: "ok", tokens: TOKENS });
    await expect(
      signInAction(null, fd({ email: "a@b.com", password: "pw", next: "//evil.com" })),
    ).rejects.toMatchObject({ digest: "NEXT_REDIRECT;push;/" });
  });

  it("returns an error and does not redirect when Cognito rejects the password", async () => {
    signIn.mockRejectedValue(cognitoError("NotAuthorizedException", "Incorrect username or password."));
    await expect(signInAction(null, fd({ email: "a@b.com", password: "wrong", next: "/" }))).resolves.toEqual({
      status: "error",
      message: "Incorrect username or password.",
    });
    expect(redirect).not.toHaveBeenCalled();
    expect(setAuthCookies).not.toHaveBeenCalled();
    expect(recordAuthEvent).toHaveBeenCalledTimes(1);
    expect(recordAuthEvent.mock.calls[0]![1]).toMatchObject({
      email: "a@b.com",
      action: "auth.login_failed",
      outcome: "failed",
    });
  });

  it("shows a generic message, naming no secret, when the Cognito client secret cannot be read", async () => {
    signIn.mockRejectedValue(secretUnavailable());
    expectGenericMessage(await signInAction(null, fd({ email: "a@b.com", password: "pw", next: "/" })));
    expect(redirect).not.toHaveBeenCalled();
  });

  it("shows the generic message, naming no variable, when Cognito's configuration is missing (#653)", async () => {
    signIn.mockRejectedValue(configMissing());
    expectNoConfiguration(await signInAction(null, fd({ email: "a@b.com", password: "pw", next: "/" })));
    expect(redirect).not.toHaveBeenCalled();
  });

  it("passes an MFA challenge back to the form without redirecting", async () => {
    signIn.mockResolvedValue({ status: "mfa", username: "u", session: "s" });
    await expect(signInAction(null, fd({ email: "a@b.com", password: "pw", next: "/" }))).resolves.toMatchObject({
      status: "mfa",
    });
    expect(redirect).not.toHaveBeenCalled();
    expect(setAuthCookies).not.toHaveBeenCalled();
    // A challenge is not a completed sign-in, so nothing is recorded yet.
    expect(recordAuthEvent).not.toHaveBeenCalled();
  });

  it("refuses empty credentials without calling Cognito", async () => {
    await expect(signInAction(null, fd({ email: "", password: "", next: "/" }))).resolves.toMatchObject({
      status: "error",
    });
    expect(signIn).not.toHaveBeenCalled();
    expect(redirect).not.toHaveBeenCalled();
  });
});

describe("completeNewPasswordAction", () => {
  it("redirects on success, recording BOTH passwordChanged and loginSucceeded", async () => {
    completeNewPassword.mockResolvedValue({ status: "ok", tokens: TOKENS });
    await expect(
      completeNewPasswordAction(null, fd({ username: "u", session: "s", newPassword: "pw", next: "/agents" })),
    ).rejects.toMatchObject({ digest: "NEXT_REDIRECT;push;/agents" });
    expect(setAuthCookies).toHaveBeenCalledWith(TOKENS);
    // Two true, distinct facts: the credential changed AND a session was established. Neither
    // substitutes for the other, so both rows are written.
    expect(recordAuthEvent).toHaveBeenCalledTimes(2);
    expect(recordAuthEvent.mock.calls[0]![1]).toMatchObject({
      email: "a@b.com",
      action: "auth.password_changed",
      outcome: "success",
    });
    expect(recordAuthEvent.mock.calls[1]![1]).toMatchObject({
      email: "a@b.com",
      action: "auth.login_succeeded",
      outcome: "success",
    });
  });

  it("records only the change, not a login, when a further challenge (e.g. MFA) follows", async () => {
    // Cognito already accepted the new password by the time it returns any result, thrown or
    // not, so a follow-up challenge does not mean the change itself failed. But no session was
    // established yet, so loginSucceeded must not fire.
    completeNewPassword.mockResolvedValue({ status: "mfa", username: "u", session: "s2" });
    await expect(
      completeNewPasswordAction(null, fd({ username: "u", session: "s", newPassword: "pw", next: "/" })),
    ).resolves.toMatchObject({ status: "mfa" });
    expect(recordAuthEvent).toHaveBeenCalledTimes(1);
    expect(recordAuthEvent.mock.calls[0]![1]).toMatchObject({ action: "auth.password_changed" });
  });

  it("returns an error and does not redirect when the change is refused", async () => {
    completeNewPassword.mockRejectedValue(
      cognitoError("InvalidPasswordException", "Password does not conform to policy."),
    );
    // Exact, so the Cognito message is pinned as reaching the user: a user's own mistake keeps its
    // message, and anything else is replaced by the generic one (lib/auth/user-facing-error.ts).
    await expect(
      completeNewPasswordAction(null, fd({ username: "u", session: "s", newPassword: "x", next: "/" })),
    ).resolves.toEqual({ status: "error", message: "Password does not conform to policy." });
    expect(redirect).not.toHaveBeenCalled();
    expect(recordAuthEvent).not.toHaveBeenCalled();
  });

  it("shows a generic message, naming no secret, when the Cognito client secret cannot be read", async () => {
    completeNewPassword.mockRejectedValue(secretUnavailable());
    expectGenericMessage(
      await completeNewPasswordAction(null, fd({ username: "u", session: "s", newPassword: "pw", next: "/" })),
    );
    expect(redirect).not.toHaveBeenCalled();
  });

  it("shows the generic message, naming no variable, when Cognito's configuration is missing (#653)", async () => {
    completeNewPassword.mockRejectedValue(configMissing());
    expectNoConfiguration(
      await completeNewPasswordAction(null, fd({ username: "u", session: "s", newPassword: "pw", next: "/" })),
    );
  });

  // It logged nothing at all, so a broken deploy failed every first sign-in without a trace.
  // logSystemError drops the user's own mistakes itself, so it is handed every failure.
  it("logs the failure as a login failure (#653)", async () => {
    const err = configMissing();
    completeNewPassword.mockRejectedValue(err);
    await completeNewPasswordAction(null, fd({ username: "u", session: "s", newPassword: "pw", next: "/" }));
    expect(logSystemError).toHaveBeenCalledWith(OPS_EVENTS.loginFailure, err);
  });
});

/**
 * Cognito signs in a person whose email is not verified, and every page then refuses the token. Saving
 * the cookies anyway sent the browser round and round: the page to the refresh route, which renewed
 * the same refused session, and back to the page, until it gave up with ERR_TOO_MANY_REDIRECTS.
 */
describe("a session the dashboard would refuse", () => {
  const REFUSED = "That email address is not verified.";
  const steps: [string, () => Promise<unknown>][] = [
    ["signInAction", () => signInAction(null, fd({ email: "a@b.com", password: "pw", next: "/" }))],
    ["completeNewPasswordAction", () => completeNewPasswordAction(null, fd({ username: "a@b.com", session: "s", newPassword: "pw", next: "/" }))],
    ["submitMfaAction", () => submitMfaAction(null, fd({ username: "a@b.com", session: "s", code: "123456", next: "/" }))],
  ];
  const actionsRecorded = () => recordAuthEvent.mock.calls.map((c) => (c[1] as { action: string }).action);

  beforeEach(() => {
    for (const step of [signIn, completeNewPassword, submitMfaCode]) step.mockResolvedValue({ status: "ok", tokens: TOKENS });
  });

  it.each(steps)("%s says why, saves no cookies and goes nowhere", async (_name, run) => {
    verifyIdToken.mockRejectedValueOnce(new UserFacingError(REFUSED));
    await expect(run()).resolves.toEqual({ status: "error", message: REFUSED });
    expect(verifyIdToken).toHaveBeenCalledWith(TOKENS.idToken);
    expect(setAuthCookies).not.toHaveBeenCalled();
    expect(redirect).not.toHaveBeenCalled();
  });

  it.each(steps)("%s records a failed login, never a successful one", async (_name, run) => {
    verifyIdToken.mockRejectedValueOnce(new UserFacingError(REFUSED));
    await run();
    expect(actionsRecorded()).toContain("auth.login_failed");
    expect(actionsRecorded()).not.toContain("auth.login_succeeded");
  });

  it("still records the new password, which Cognito has already saved", async () => {
    verifyIdToken.mockRejectedValueOnce(new UserFacingError(REFUSED));
    await completeNewPasswordAction(null, fd({ username: "a@b.com", session: "s", newPassword: "pw", next: "/" }));
    expect(actionsRecorded()).toEqual(["auth.password_changed", "auth.login_failed"]);
  });

  it("logs a check that could not run, and shows the generic message", async () => {
    const err = new Error("fetching the pool's keys timed out");
    verifyIdToken.mockRejectedValueOnce(err);
    expectGenericMessage(await signInAction(null, fd({ email: "a@b.com", password: "pw", next: "/" })));
    expect(logSystemError).toHaveBeenCalledWith(OPS_EVENTS.loginFailure, err);
    expect(setAuthCookies).not.toHaveBeenCalled();
  });
});

// The username field is whatever the browser sends. Cognito accepts more than one name for a person.
it("records a sign-in as the person Cognito signed in, not as what was typed", async () => {
  signIn.mockResolvedValue({ status: "ok", tokens: TOKENS });
  await expect(signInAction(null, fd({ email: "someone-else", password: "pw", next: "/" }))).rejects.toThrow("NEXT_REDIRECT");
  expect(recordAuthEvent.mock.calls[0]![1]).toMatchObject({ email: "a@b.com", action: "auth.login_succeeded" });
});

it("still signs in, recording what was typed, when the token cannot be read", async () => {
  signIn.mockResolvedValue({ status: "ok", tokens: { ...TOKENS, idToken: "unreadable" } });
  await expect(signInAction(null, fd({ email: "a@b.com", password: "pw", next: "/" }))).rejects.toThrow("NEXT_REDIRECT");
  expect(recordAuthEvent.mock.calls[0]![1]).toMatchObject({ email: "a@b.com", action: "auth.login_succeeded" });
});

describe("submitMfaAction", () => {
  it("redirects on success", async () => {
    submitMfaCode.mockResolvedValue({ status: "ok", tokens: TOKENS });
    await expect(
      submitMfaAction(null, fd({ username: "u", session: "s", code: "123456", next: "/reports" })),
    ).rejects.toMatchObject({ digest: "NEXT_REDIRECT;push;/reports" });
    expect(setAuthCookies).toHaveBeenCalledWith(TOKENS);
    // An MFA-completed sign-in is the ONLY place a loginSucceeded event is ever recorded for an
    // MFA-enabled user: signInAction stops at the "mfa" challenge and records nothing.
    expect(recordAuthEvent).toHaveBeenCalledTimes(1);
    expect(recordAuthEvent.mock.calls[0]![1]).toMatchObject({
      email: "a@b.com",
      action: "auth.login_succeeded",
      outcome: "success",
    });
  });

  it("returns an error and does not redirect on a bad code", async () => {
    // Worded differently from the action's own fallback ("Invalid code."), so this pins that the
    // Cognito message itself reaches the user rather than a fallback that happens to match it.
    submitMfaCode.mockRejectedValue(cognitoError("CodeMismatchException", "Invalid code received for user"));
    await expect(
      submitMfaAction(null, fd({ username: "u", session: "s", code: "000000", next: "/" })),
    ).resolves.toEqual({ status: "error", message: "Invalid code received for user" });
    expect(redirect).not.toHaveBeenCalled();
    expect(recordAuthEvent).toHaveBeenCalledTimes(1);
    expect(recordAuthEvent.mock.calls[0]![1]).toMatchObject({
      email: "u",
      action: "auth.login_failed",
      outcome: "failed",
    });
  });

  it("shows a generic message, naming no secret, when the Cognito client secret cannot be read", async () => {
    submitMfaCode.mockRejectedValue(secretUnavailable());
    expectGenericMessage(
      await submitMfaAction(null, fd({ username: "u", session: "s", code: "123456", next: "/" })),
    );
    expect(redirect).not.toHaveBeenCalled();
  });

  it("shows the generic message, naming no variable, when Cognito's configuration is missing (#653)", async () => {
    submitMfaCode.mockRejectedValue(configMissing());
    expectNoConfiguration(
      await submitMfaAction(null, fd({ username: "u", session: "s", code: "123456", next: "/" })),
    );
  });

  it("logs the failure as a login failure (#653)", async () => {
    const err = configMissing();
    submitMfaCode.mockRejectedValue(err);
    await submitMfaAction(null, fd({ username: "u", session: "s", code: "123456", next: "/" }));
    expect(logSystemError).toHaveBeenCalledWith(OPS_EVENTS.loginFailure, err);
  });

  it("records nothing when a further challenge is returned instead of a completed sign-in", async () => {
    submitMfaCode.mockResolvedValue({ status: "new_password_required", username: "u", session: "s2" });
    await expect(
      submitMfaAction(null, fd({ username: "u", session: "s", code: "123456", next: "/" })),
    ).resolves.toMatchObject({ status: "new_password_required" });
    expect(redirect).not.toHaveBeenCalled();
    expect(recordAuthEvent).not.toHaveBeenCalled();
  });
});

describe("sign-in rate limiting (in-action secondary)", () => {
  it("signInAction returns a throttle message and skips Cognito when over the limit", async () => {
    enforceSigninActionLimit.mockResolvedValueOnce({ allowed: false });
    const res = await signInAction(null, fd({ email: "a@b.c", password: "pw" }));
    expect(res).toEqual({ status: "error", message: "Too many attempts. Wait a few minutes and try again." });
    expect(signIn).not.toHaveBeenCalled();
  });

  it("submitMfaAction is also throttled", async () => {
    enforceSigninActionLimit.mockResolvedValueOnce({ allowed: false });
    const res = await submitMfaAction(null, fd({ username: "a@b.c", session: "s", code: "123456" }));
    expect(res).toEqual({ status: "error", message: "Too many attempts. Wait a few minutes and try again." });
    expect(submitMfaCode).not.toHaveBeenCalled();
  });

  it("a within-limit attempt proceeds to Cognito as before", async () => {
    enforceSigninActionLimit.mockResolvedValue({ allowed: true });
    signIn.mockResolvedValueOnce({ status: "mfa", session: "s" });
    const res = await signInAction(null, fd({ email: "a@b.c", password: "pw" }));
    expect(signIn).toHaveBeenCalledTimes(1);
    expect(res).toMatchObject({ status: "mfa" });
  });
});
