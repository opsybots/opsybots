// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  EXPECTED_SERVER_ERRORS,
  MAX_FRAME_LENGTH,
  classifyUnhandled,
  firstAppFrame,
  isFrameworkControlFlow,
} from "./unhandled";

// THE ONE THAT MATTERS. The first line of a stack is `Name: message`, and the message is exactly
// what the privacy rule keeps out of CloudWatch. It is also sitting on line 0 of the most
// convenient field to log.
describe("firstAppFrame and the error message", () => {
  const withSecret = [
    "Error: failed to load account for alice@customer.com in bucket acme-prod-findings",
    "    at loadAccount (/app/.next/server/chunks/8123.js:12:45)",
    "    at async /app/node_modules/next/dist/server/render.js:9:1",
  ].join("\n");

  it("never returns anything from the message line", () => {
    const frame = firstAppFrame(withSecret);
    expect(frame).toBeDefined();
    expect(frame).not.toContain("alice@customer.com");
    expect(frame).not.toContain("acme-prod-findings");
    expect(frame).not.toContain("failed to load");
  });

  it("returns the first frame from our own code", () => {
    expect(firstAppFrame(withSecret)).toBe("/app/.next/server/chunks/8123.js:12:45");
  });

  // "skip one line" is not enough: a message can wrap, and an aggregate error's can be long.
  it("survives a MULTI-LINE message without reading any of it", () => {
    const stack = [
      "Error: something failed",
      "  caused by: connection to db-prod-1.internal refused",
      "  detail: user carol@customer.com",
      "    at query (/app/.next/server/chunks/1.js:1:1)",
    ].join("\n");
    expect(firstAppFrame(stack)).toBe("/app/.next/server/chunks/1.js:1:1");
  });

  it("skips framework and runtime frames, which we cannot act on", () => {
    const stack = [
      "TypeError: x",
      "    at Object.g (/app/node_modules/next/dist/server/a.js:1:1)",
      "    at process (node:internal/process/task_queues:95:5)",
      "    at ours (/app/.next/server/chunks/7.js:3:9)",
    ].join("\n");
    expect(firstAppFrame(stack)).toBe("/app/.next/server/chunks/7.js:3:9");
  });

  it("returns the LOCATION only, never the function name", () => {
    const stack = "Error: x\n    at Object.renderAccountFor (/app/x.js:1:2)";
    expect(firstAppFrame(stack)).toBe("/app/x.js:1:2");
    expect(firstAppFrame(stack)).not.toContain("renderAccountFor");
  });

  it("handles the bare frame form with no function name", () => {
    expect(firstAppFrame("Error: x\n    at /app/y.js:4:5")).toBe("/app/y.js:4:5");
  });

  it("returns undefined rather than a guess when there is no usable frame", () => {
    expect(firstAppFrame(undefined)).toBeUndefined();
    expect(firstAppFrame("")).toBeUndefined();
    expect(firstAppFrame("Error: just a message")).toBeUndefined();
    expect(firstAppFrame(42)).toBeUndefined();
    expect(firstAppFrame("Error: x\n    at /app/node_modules/only/framework.js:1:1")).toBeUndefined();
  });

  it("drops an absurdly long frame instead of logging it", () => {
    const long = `/app/${"a".repeat(MAX_FRAME_LENGTH)}.js:1:1`;
    expect(firstAppFrame(`Error: x\n    at ${long}`)).toBeUndefined();
  });
});

describe("isFrameworkControlFlow", () => {
  // redirect() and notFound() signal by THROWING. A catch-all that pages on every redirect is
  // worse than no catch-all.
  it("recognises Next's redirect and not-found signals", () => {
    expect(isFrameworkControlFlow({ digest: "NEXT_REDIRECT;replace;/login;307;" })).toBe(true);
    expect(isFrameworkControlFlow({ digest: "NEXT_NOT_FOUND" })).toBe(true);
    expect(isFrameworkControlFlow({ digest: "NEXT_HTTP_ERROR_FALLBACK;404" })).toBe(true);
  });

  it("does not mistake a real error's digest for control flow", () => {
    expect(isFrameworkControlFlow({ digest: "3092741021" })).toBe(false);
    expect(isFrameworkControlFlow(new Error("boom"))).toBe(false);
    expect(isFrameworkControlFlow(null)).toBe(false);
  });
});

describe("classifyUnhandled", () => {
  it("drops framework control flow entirely", () => {
    expect(classifyUnhandled({ digest: "NEXT_REDIRECT;replace;/login;307;" })).toBeNull();
  });

  // The same mistake EXPECTED_USER_ERRORS exists to prevent, one layer up: a viewer opening an
  // admin page must not page anyone.
  it("logs a deliberate app error but does NOT count it as a failure", () => {
    for (const name of EXPECTED_SERVER_ERRORS) {
      const err = Object.assign(new Error("nope"), { name });
      const v = classifyUnhandled(err);
      expect({ name, alarm: v?.alarm }).toEqual({ name, alarm: false });
      expect(v?.detail.error).toBe(name);
    }
  });

  it("counts an ordinary error as a failure", () => {
    expect(classifyUnhandled(new TypeError("x"))?.alarm).toBe(true);
  });

  it("carries the route PATTERN, which names the code, not the customer's account", () => {
    const v = classifyUnhandled(new Error("x"), {
      route: "/accounts/[accountId]",
      routeType: "render",
    });
    expect(v?.detail.route).toBe("/accounts/[accountId]");
    expect(v?.detail.routeType).toBe("render");
  });

  it("never carries the message, on any path", () => {
    const err = Object.assign(new Error("bucket acme-prod-findings is not readable"), {
      digest: "998877",
      stack: "Error: bucket acme-prod-findings is not readable\n    at f (/app/a.js:1:1)",
    });
    const detail = classifyUnhandled(err, { route: "/findings" })!.detail;
    expect(JSON.stringify(detail)).not.toContain("acme-prod-findings");
    expect(detail).toEqual({
      error: "Error",
      digest: "998877",
      route: "/findings",
      frame: "/app/a.js:1:1",
    });
  });

  it("names an unnameable throw rather than crashing on it", () => {
    expect(classifyUnhandled("just a string")?.detail.error).toBe("unknown");
    expect(classifyUnhandled(null)?.detail.error).toBe("unknown");
    expect(classifyUnhandled(undefined)?.detail.error).toBe("unknown");
  });
});
