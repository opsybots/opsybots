// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const associateSoftwareToken = vi.fn();
const verifySoftwareToken = vi.fn();
const setTotpPreferred = vi.fn();
const readAuthCookie = vi.fn();
const getSession = vi.fn();
// Rest-typed so assertions below can index into mock.calls.
const recordAuthEvent = vi.fn(async (..._args: unknown[]) => undefined);
const logOpsError = vi.fn();
const logSystemError = vi.fn();

vi.mock("qrcode", () => ({ default: { toDataURL: vi.fn(async () => "data:image/png;base64,x") } }));
vi.mock("@/lib/auth/cognito", () => ({
  associateSoftwareToken: (...a: unknown[]) => associateSoftwareToken(...a),
  verifySoftwareToken: (...a: unknown[]) => verifySoftwareToken(...a),
  setTotpPreferred: (...a: unknown[]) => setTotpPreferred(...a),
}));
vi.mock("@/lib/auth/cookies", () => ({
  readAuthCookie: (...a: unknown[]) => readAuthCookie(...a),
}));
vi.mock("@/lib/auth/session", () => ({
  getSession: (...a: unknown[]) => getSession(...a),
}));
vi.mock("@/lib/audit/auth-events", () => ({
  recordAuthEvent: (...a: unknown[]) => recordAuthEvent(...a),
  liveAuthEventDeps: {},
}));
// OPS_EVENTS is spread through for real so its keys stay live; only logOpsError is stubbed so it
// can be asserted on.
vi.mock("@/lib/observability/ops-event", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/observability/ops-event")>()),
  logOpsError: (...a: unknown[]) => logOpsError(...a),
  logSystemError: (...a: unknown[]) => logSystemError(...a),
}));

import { beginEnrollAction, confirmEnrollAction } from "./actions";
import { SERVICE_UNAVAILABLE_MESSAGE, UserFacingError } from "@/lib/auth/user-facing-error";

function fd(entries: Record<string, string>): FormData {
  const f = new FormData();
  for (const [k, v] of Object.entries(entries)) f.append(k, v);
  return f;
}

beforeEach(() => {
  vi.clearAllMocks();
  readAuthCookie.mockResolvedValue("access-token");
  getSession.mockResolvedValue({ sub: "sub-1", email: "a@example.com" });
});

describe("confirmEnrollAction", () => {
  it("records mfaEnrolled on a successful verification", async () => {
    associateSoftwareToken.mockResolvedValue({ secret: "SECRET" });
    verifySoftwareToken.mockResolvedValue(undefined);
    setTotpPreferred.mockResolvedValue(undefined);
    const r = await confirmEnrollAction(null, fd({ code: "123456" }));
    expect(r).toEqual({ status: "ok" });
    expect(recordAuthEvent).toHaveBeenCalledTimes(1);
    expect(recordAuthEvent.mock.calls[0]![1]).toMatchObject({
      email: "a@example.com",
      action: "auth.mfa_enrolled",
      outcome: "success",
    });
  });

  it("records nothing when verification fails", async () => {
    // Cognito's answer to a wrong code here, by name; its message reaches the user (#653).
    verifySoftwareToken.mockRejectedValue(
      Object.assign(new Error("Code mismatch"), { name: "EnableSoftwareTokenMFAException" }),
    );
    const r = await confirmEnrollAction(null, fd({ code: "000000" }));
    expect(r).toEqual({ status: "error", message: "Code mismatch" });
    expect(setTotpPreferred).not.toHaveBeenCalled();
    expect(recordAuthEvent).not.toHaveBeenCalled();
  });

  it("refuses an empty code without calling Cognito or recording anything", async () => {
    const r = await confirmEnrollAction(null, fd({ code: "" }));
    expect(r.status).toBe("error");
    expect(verifySoftwareToken).not.toHaveBeenCalled();
    expect(recordAuthEvent).not.toHaveBeenCalled();
  });

  // #653: an error nobody wrote for the person at the form gets the generic message.
  it("shows the generic message, naming no variable, when Cognito's configuration is missing", async () => {
    verifySoftwareToken.mockRejectedValue(new Error("COGNITO_REGION / COGNITO_CLIENT_ID are required"));
    const r = await confirmEnrollAction(null, fd({ code: "123456" }));
    expect(r).toEqual({ status: "error", message: SERVICE_UNAVAILABLE_MESSAGE });
  });

  // #653 review: hiding the error must not also hide it from the logs.
  it("logs a failure that is not the user's own as a login failure at MFA setup", async () => {
    const err = new Error("COGNITO_REGION / COGNITO_CLIENT_ID are required");
    verifySoftwareToken.mockRejectedValue(err);
    await confirmEnrollAction(null, fd({ code: "123456" }));
    expect(logSystemError).toHaveBeenCalledWith("login_failure", err, { step: "mfa_setup" });
  });

  // VerifySoftwareToken's code must be six digits; anything else came back as an
  // InvalidParameterException, which now reads as a system failure. Refuse it here instead.
  it("refuses a code that is not six digits without calling Cognito", async () => {
    const r = await confirmEnrollAction(null, fd({ code: "12345" }));
    expect(r).toEqual({ status: "error", message: "Enter the 6-digit code from your authenticator." });
    expect(verifySoftwareToken).not.toHaveBeenCalled();
  });

  it("accepts a code typed with spaces", async () => {
    verifySoftwareToken.mockResolvedValue(undefined);
    setTotpPreferred.mockResolvedValue(undefined);
    expect(await confirmEnrollAction(null, fd({ code: " 123 456 " }))).toEqual({ status: "ok" });
    expect(verifySoftwareToken).toHaveBeenCalledWith("access-token", "123456");
  });

  it("keeps the wording of a code that did not verify", async () => {
    verifySoftwareToken.mockRejectedValue(new UserFacingError("MFA code verification failed"));
    const r = await confirmEnrollAction(null, fd({ code: "123456" }));
    expect(r).toEqual({ status: "error", message: "MFA code verification failed" });
  });

  it("keeps the wording when the session has no access token", async () => {
    readAuthCookie.mockResolvedValue(undefined);
    const r = await confirmEnrollAction(null, fd({ code: "123456" }));
    expect(r).toEqual({ status: "error", message: "not authenticated" });
  });

  // setTotpPreferred has already landed by this point (the enrollment genuinely happened), so a
  // missing session must not turn success into an error; it must instead be an ALARMABLE marker,
  // the one audit gap in this flow that would otherwise be invisible.
  it("still reports success, but marks the gap, when the session cannot be resolved", async () => {
    associateSoftwareToken.mockResolvedValue({ secret: "SECRET" });
    verifySoftwareToken.mockResolvedValue(undefined);
    setTotpPreferred.mockResolvedValue(undefined);
    getSession.mockResolvedValue(null);
    const r = await confirmEnrollAction(null, fd({ code: "123456" }));
    expect(r).toEqual({ status: "ok" });
    expect(recordAuthEvent).not.toHaveBeenCalled();
    expect(logOpsError).toHaveBeenCalledTimes(1);
    expect(logOpsError).toHaveBeenCalledWith("audit_write_failed", { action: "auth.mfa_enrolled" });
  });
});

// beginEnrollAction is deliberately NOT audited: it starts a flow that may be
// abandoned, so recording it would log an enrollment that never completed.
describe("beginEnrollAction", () => {
  it("never records an auth event, even on success", async () => {
    associateSoftwareToken.mockResolvedValue({ secret: "SECRET" });
    const r = await beginEnrollAction();
    expect(r).toMatchObject({ secret: "SECRET" });
    expect(recordAuthEvent).not.toHaveBeenCalled();
  });

  it("shows the generic message, naming no variable, when Cognito's configuration is missing (#653)", async () => {
    associateSoftwareToken.mockRejectedValue(new Error("COGNITO_REGION / COGNITO_CLIENT_ID are required"));
    expect(await beginEnrollAction()).toEqual({ error: SERVICE_UNAVAILABLE_MESSAGE });
  });

  it("keeps the wording when the session has no access token", async () => {
    readAuthCookie.mockResolvedValue(undefined);
    expect(await beginEnrollAction()).toEqual({ error: "not authenticated" });
  });

  it("logs a failure that is not the user's own as a login failure at MFA setup (#653)", async () => {
    const err = new Error("AssociateSoftwareToken returned no SecretCode");
    associateSoftwareToken.mockRejectedValue(err);
    await beginEnrollAction();
    expect(logSystemError).toHaveBeenCalledWith("login_failure", err, { step: "mfa_setup" });
  });
});
