// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { MAX_FIELD_LENGTH, sanitizeClientErrorReport } from "./client-report";

// This endpoint is reachable with no session, so everything it accepts is attacker-controlled
// text heading for a log group the install pays for.
describe("sanitizeClientErrorReport", () => {
  it("keeps an ordinary report", () => {
    expect(
      sanitizeClientErrorReport({ error: "TypeError", digest: "998877", route: "/findings" }),
    ).toEqual({ error: "TypeError", digest: "998877", route: "/findings", boundary: "error" });
  });

  it("refuses anything that is not an object", () => {
    for (const v of [null, undefined, "x", 3, [], [{ error: "a" }]]) {
      expect(sanitizeClientErrorReport(v)).toBeNull();
    }
  });

  it("refuses a report with no usable error name, rather than logging a shrug", () => {
    expect(sanitizeClientErrorReport({ digest: "1" })).toBeNull();
    expect(sanitizeClientErrorReport({ error: "" })).toBeNull();
    expect(sanitizeClientErrorReport({ error: 42 })).toBeNull();
    expect(sanitizeClientErrorReport({ error: "\n\r\t" })).toBeNull();
  });

  it("drops fields it does not know about, so a caller cannot choose our log contents", () => {
    const out = sanitizeClientErrorReport({
      error: "TypeError",
      message: "user alice@customer.com could not load acme-prod",
      stack: "Error: secret\n at x",
      opsEvent: "health_check_failed",
      level: "error",
    })!;
    expect(Object.keys(out).sort()).toEqual(["boundary", "error"]);
    expect(JSON.stringify(out)).not.toContain("alice@customer.com");
    // Especially these two: a caller must not be able to forge another marker or raise a level.
    expect(out.opsEvent).toBeUndefined();
    expect(out.level).toBeUndefined();
  });

  it("strips characters that would make a marker unreadable", () => {
    const out = sanitizeClientErrorReport({ error: 'Type"Error\n{"opsEvent":"login_failure"}' })!;
    expect(out.error).not.toMatch(/["\n{}]/);
  });

  it("caps every field", () => {
    const out = sanitizeClientErrorReport({
      error: "A".repeat(MAX_FIELD_LENGTH * 4),
      digest: "B".repeat(MAX_FIELD_LENGTH * 4),
      route: "/" + "c".repeat(MAX_FIELD_LENGTH * 4),
    })!;
    expect(out.error).toHaveLength(MAX_FIELD_LENGTH);
    expect(out.digest).toHaveLength(MAX_FIELD_LENGTH);
    expect(out.route).toHaveLength(MAX_FIELD_LENGTH);
  });

  it("records which boundary caught it, defaulting to the nested one", () => {
    expect(sanitizeClientErrorReport({ error: "E", boundary: "global-error" })!.boundary).toBe(
      "global-error",
    );
    expect(sanitizeClientErrorReport({ error: "E", boundary: "nonsense" })!.boundary).toBe("error");
    expect(sanitizeClientErrorReport({ error: "E" })!.boundary).toBe("error");
  });
});
