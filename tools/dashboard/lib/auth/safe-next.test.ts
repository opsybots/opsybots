// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { safeNext, MAX_NEXT_LENGTH } from "./safe-next";

describe("safeNext", () => {
  it("keeps an ordinary internal path", () => {
    expect(safeNext("/findings")).toBe("/findings");
    expect(safeNext("/accounts/123?tab=agents")).toBe("/accounts/123?tab=agents");
  });

  // The whole point of the guard: ?next= is attacker-suppliable via the login URL, so a
  // value that navigates OFF-SITE must never survive.
  it("rejects the protocol-relative form, which browsers treat as an absolute URL", () => {
    expect(safeNext("//evil.com")).toBe("/");
    expect(safeNext("//evil.com/path")).toBe("/");
  });

  it("rejects the backslash form, which some browsers normalise into protocol-relative", () => {
    expect(safeNext("/\\evil.com")).toBe("/");
    expect(safeNext("/\\/evil.com")).toBe("/");
  });

  it("rejects an absolute URL", () => {
    expect(safeNext("https://evil.com")).toBe("/");
    expect(safeNext("http://evil.com")).toBe("/");
  });

  it("rejects a relative path with no leading slash", () => {
    expect(safeNext("findings")).toBe("/");
    expect(safeNext("../etc")).toBe("/");
  });

  // The form posts `next` as a hidden field, so a crafted POST can omit it or send a File.
  it("falls back to / for absent or non-string input", () => {
    expect(safeNext(null)).toBe("/");
    expect(safeNext(undefined)).toBe("/");
    expect(safeNext("")).toBe("/");
    expect(safeNext(123)).toBe("/");
  });
});

// #505 made the query string part of `next`, which is only safe because this guard bounds what
// can reach a Location header. These are the rules that pay for that.
describe("safeNext and the query string", () => {
  it("keeps a scoped deep link intact", () => {
    expect(safeNext("/findings?practice=cloudtrail-all-regions&showSuppressed=1")).toBe(
      "/findings?practice=cloudtrail-all-regions&showSuppressed=1",
    );
    expect(safeNext("/findings?severity=high#row-3")).toBe("/findings?severity=high#row-3");
  });

  // A raw CR or LF in a header value is the response-splitting shape. A legitimate path carries
  // them percent-encoded, which is untouched, so nothing real is lost.
  it("rejects control characters anywhere in the value", () => {
    expect(safeNext("/findings\r\nSet-Cookie: a=b")).toBe("/");
    expect(safeNext("/findings\nX-Injected: 1")).toBe("/");
    expect(safeNext("/findings\tfoo")).toBe("/");
    expect(safeNext("/findings\x00")).toBe("/");
    expect(safeNext("/\x7Ffindings")).toBe("/");
  });

  it("keeps a percent-encoded newline, which is an ordinary path character", () => {
    expect(safeNext("/findings?q=%0A")).toBe("/findings?q=%0A");
  });

  it("rejects a value past the length cap", () => {
    expect(safeNext(`/findings?q=${"a".repeat(MAX_NEXT_LENGTH)}`)).toBe("/");
    expect(safeNext(`/${"a".repeat(MAX_NEXT_LENGTH - 1)}`)).toHaveLength(MAX_NEXT_LENGTH);
  });

  // The off-site rules must still hold once a query string is in play.
  it("still rejects an off-site target that carries a query string", () => {
    expect(safeNext("//evil.com?next=/findings")).toBe("/");
    expect(safeNext("/\\evil.com?a=1")).toBe("/");
    expect(safeNext("https://evil.com/?a=1")).toBe("/");
  });
});

// Customer-edition C finding 31: behind a customer domain with other base path mappings,
// "/../tool" after /app would leave the dashboard for another app on the same host after sign-in
// or a refresh. No producer writes a dot segment, so nothing legitimate is lost.
describe("safeNext and dot segments", () => {
  it.each([
    "/..",
    "/../tool",
    "/findings/../../tool",
    "/./findings",
    "/%2e%2e/tool",
    "/%2E%2e/tool",
    "/.%2e/tool",
    "/..\\tool",
    "/findings\\..\\..\\tool",
    "/%2e%2e\\tool",
    "/.%2e\\tool",
    "/%2e/x",
    "/%2e./tool",
    // URL parsing trims trailing spaces (and C0 controls) from the whole string before it
    // resolves it, so these resolve exactly like "/.." and "/%2e%2e".
    "/.. ",
    "/%2e%2e ",
    "/..  ",
  ])(
    "rejects %s",
    (next) => {
      expect(safeNext(next)).toBe("/");
    },
  );

  // Only the whole string's trailing spaces are trimmed by a resolver, and safeNext still hands
  // back what it was given: a trailing space on an ordinary path passes through unchanged.
  it("keeps a trailing space on an ordinary path exactly as given", () => {
    expect(safeNext("/findings ")).toBe("/findings ");
  });

  it("keeps dots that are not whole segments, and dots in the query or fragment", () => {
    expect(safeNext("/findings/v1.2")).toBe("/findings/v1.2");
    expect(safeNext("/findings/...x")).toBe("/findings/...x");
    expect(safeNext("/findings?q=../x")).toBe("/findings?q=../x");
    expect(safeNext("/findings#..")).toBe("/findings#..");
    // A whole dot segment inside the query or fragment is still not a path segment.
    expect(safeNext("/findings?q=/../x")).toBe("/findings?q=/../x");
    expect(safeNext("/findings#/../x")).toBe("/findings#/../x");
  });
});
