// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, afterEach } from "vitest";
import { isExpectedUserError, logOpsError, logOpsInfo, logSystemError, OPS_EVENTS } from "./ops-event";

afterEach(() => vi.restoreAllMocks());

function captureStderr(): () => string[] {
  const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  // Each marker is written as one line with a trailing newline; strip it so the existing
  // assertions, which JSON.parse the captured value, keep reading a bare JSON document.
  return () => spy.mock.calls.map((c) => String(c[0]).replace(/\n$/, ""));
}

describe("isExpectedUserError", () => {
  it("is true for a wrong-password NotAuthorizedException", () => {
    expect(isExpectedUserError({ name: "NotAuthorizedException" })).toBe(true);
  });

  it("is true for a bad verification CodeMismatchException", () => {
    expect(isExpectedUserError({ name: "CodeMismatchException" })).toBe(true);
  });

  // #653. Cognito's answer to a wrong code at MFA enrollment (VerifySoftwareToken).
  it("is true for a wrong enrollment code, EnableSoftwareTokenMFAException", () => {
    expect(isExpectedUserError({ name: "EnableSoftwareTokenMFAException" })).toBe(true);
  });

  // #653 review. Cognito also answers NotAuthorizedException when the app client's secret is wrong
  // or missing. That is a deployment fault: it must be counted, and its text (which names the app
  // client) must not reach the page.
  it("is false for a NotAuthorizedException about the app client's secret", () => {
    expect(
      isExpectedUserError({ name: "NotAuthorizedException", message: "Unable to verify secret hash for client 1example" }),
    ).toBe(false);
    expect(
      isExpectedUserError({
        name: "NotAuthorizedException",
        message: "Client 1example is configured for secret but secret was not received",
      }),
    ).toBe(false);
    expect(isExpectedUserError({ name: "NotAuthorizedException", message: "Incorrect username or password." })).toBe(true);
  });

  // An error the dashboard wrote for the person at the form is theirs, not a system failure.
  it("is true for a UserFacingError", () => {
    expect(isExpectedUserError({ name: "UserFacingError", message: "not authenticated" })).toBe(true);
  });

  it("is false for a system error (e.g. a DB failure or unknown Cognito outage)", () => {
    expect(isExpectedUserError(new Error("connection refused"))).toBe(false);
    expect(isExpectedUserError({ name: "InternalErrorException" })).toBe(false);
  });

  it("is false for a non-error value", () => {
    expect(isExpectedUserError(undefined)).toBe(false);
    expect(isExpectedUserError("nope")).toBe(false);
  });
});

describe("logOpsError", () => {
  it("emits one JSON line carrying opsEvent (the metric-filter key)", () => {
    const read = captureStderr();
    logOpsError(OPS_EVENTS.reportDeliveryFailure, { step: "send" });
    const lines = read();
    expect(lines).toHaveLength(1);
    const parsed = JSON.parse(lines[0]!);
    expect(parsed.opsEvent).toBe("report_delivery_failure");
    expect(parsed.step).toBe("send");
  });
});

describe("logSystemError", () => {
  it("emits a marker for a genuine system error and returns true", () => {
    const read = captureStderr();
    const emitted = logSystemError(OPS_EVENTS.loginFailure, { name: "InternalErrorException" });
    expect(emitted).toBe(true);
    const parsed = JSON.parse(read()[0]!);
    expect(parsed.opsEvent).toBe("login_failure");
    expect(parsed.error).toBe("InternalErrorException");
  });

  it("stays SILENT for an expected user error (a wrong password) and returns false", () => {
    const read = captureStderr();
    const emitted = logSystemError(OPS_EVENTS.loginFailure, { name: "NotAuthorizedException" });
    expect(emitted).toBe(false);
    expect(read()).toHaveLength(0);
  });

  it("logs only the error name, never a message that could carry PII", () => {
    const read = captureStderr();
    logSystemError(OPS_EVENTS.loginFailure, new Error("user alice@example.com is disabled"));
    const parsed = JSON.parse(read()[0]!);
    expect(parsed.error).toBe("Error");
    expect(read()[0]).not.toContain("alice@example.com");
  });
});

describe("marker wire format", () => {
  it("writes ONE bare JSON line with a trailing newline and no prefix", () => {
    const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    logOpsError(OPS_EVENTS.jobsPassFailure, { reason: "watchdog" });

    expect(spy).toHaveBeenCalledTimes(1);
    const raw = String(spy.mock.calls[0]![0]);

    // Exactly one trailing newline, so two markers cannot share a CloudWatch log event.
    expect(raw.endsWith("\n")).toBe(true);
    expect(raw.slice(0, -1)).not.toContain("\n");

    // THE load-bearing property. Every metric filter is `{ $.opsEvent = "..." }`, which only
    // matches when the whole log event is valid JSON. console.error on Lambda prefixes the
    // line with a timestamp, request id and level, which breaks exactly this. See the spec's
    // section 4.1, P2 and P3.
    expect(raw.startsWith("{")).toBe(true);
    const parsed = JSON.parse(raw.slice(0, -1));
    expect(parsed.opsEvent).toBe("jobs_pass_failure");
    expect(parsed.reason).toBe("watchdog");
  });

  it("does not route markers through console, which Lambda wraps", () => {
    const stream = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    logOpsInfo(OPS_EVENTS.jobsPassComplete, { jobs: 7 });
    expect(stream).toHaveBeenCalledTimes(1);
    expect(consoleError).not.toHaveBeenCalled();
  });
});

describe("the update check markers (check-in and updates spec 4.3)", () => {
  it("pins the three names, which an operator's metric filter matches by value", () => {
    expect(OPS_EVENTS.updateCheckOk).toBe("update_check_ok");
    expect(OPS_EVENTS.updateCheckFailed).toBe("update_check_failed");
    expect(OPS_EVENTS.updateCheckFailure).toBe("update_check_failure");
  });

  it("pins the Updates page's stack-read marker (spec 4.7, Progress and failures)", () => {
    expect(OPS_EVENTS.updatesStackReadFailed).toBe("updates_stack_read_failed");
  });

  it("pins the update notice's failure marker (spec 4.7, The notice)", () => {
    expect(OPS_EVENTS.updatesNoticeFailed).toBe("updates_notice_failed");
  });

  it("keeps every event name unique, so one filter never matches two markers", () => {
    const names = Object.values(OPS_EVENTS);
    expect(new Set(names).size).toBe(names.length);
  });
});
