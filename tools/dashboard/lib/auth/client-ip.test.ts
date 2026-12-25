// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, afterEach, afterAll } from "vitest";
import * as ip from "./client-ip";
import { clientIpFromHeaders } from "./client-ip";
import { OPS_EVENTS } from "@/lib/observability/ops-event";

// clientIpFromHeaders writes nothing to stderr on any path: the caller decides whether an unresolved
// IP is worth a marker (the sign-in limiter logs signin_ip_unresolved), and the function has no such
// marker at all (customer-edition C spec finding 13). One spy for the whole file.
const stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
afterEach(() => {
  stderr.mockClear();
});
afterAll(() => {
  stderr.mockRestore();
});

// The tests below send an X-Forwarded-For whose two-hop reading would have produced 70.41.3.18, so a
// regression that brings the fallback back returns that address instead of "unknown" and fails here.
const TWO_HOP_XFF = "70.41.3.18, 203.0.113.7";

// Customer-edition C spec 4.5: the client IP is the converter's x-opsybots-client-ip only, which
// opennext/apigw-converter.ts writes from API Gateway's source IP after dropping every client copy.
// X-Forwarded-For is not read, because API Gateway appends the real address to a client-supplied one.
describe("clientIpFromHeaders", () => {
  it("takes the converter's header", () => {
    expect(clientIpFromHeaders(new Headers({ "x-opsybots-client-ip": "198.51.100.10" }))).toEqual({
      ip: "198.51.100.10",
      source: "api-gateway",
    });
  });

  it("takes an IPv6 address", () => {
    expect(clientIpFromHeaders(new Headers({ "x-opsybots-client-ip": "2001:db8::1" }))).toEqual({
      ip: "2001:db8::1",
      source: "api-gateway",
    });
  });

  it("ignores X-Forwarded-For, however plausible its chain", () => {
    expect(clientIpFromHeaders(new Headers({ "x-forwarded-for": TWO_HOP_XFF }))).toEqual({
      ip: "unknown",
      source: "unknown",
    });
    const both = new Headers({ "x-opsybots-client-ip": "198.51.100.10", "x-forwarded-for": "6.6.6.6, " + TWO_HOP_XFF });
    expect(clientIpFromHeaders(both)).toEqual({ ip: "198.51.100.10", source: "api-gateway" });
  });

  it("ignores CloudFront-Viewer-Address and X-Forwarded-For entirely", () => {
    const h = new Headers({ "cloudfront-viewer-address": "6.6.6.6:443", "x-forwarded-for": TWO_HOP_XFF });
    expect(clientIpFromHeaders(h)).toEqual({ ip: "unknown", source: "unknown" });
  });

  it("returns unknown for a malformed value, rather than falling back", () => {
    for (const bad of ["", "garbage", "198.51.100.10:443", "6.6.6.6, 7.7.7.7"]) {
      const h = new Headers({ "x-opsybots-client-ip": bad, "x-forwarded-for": TWO_HOP_XFF });
      expect(clientIpFromHeaders(h)).toEqual({ ip: "unknown", source: "unknown" });
    }
  });

  it("returns unknown when no header is present", () => {
    expect(clientIpFromHeaders(new Headers())).toEqual({ ip: "unknown", source: "unknown" });
  });

  // Spec finding 13: there is no marker for an unresolved IP. The spy at the top of the file is
  // cleared before each call, so a line written by an earlier case cannot be blamed on this one.
  it.each([
    ["the header is missing", {}],
    ["the value is malformed", { "x-opsybots-client-ip": "garbage" }],
    ["only CloudFront-Viewer-Address is present", { "cloudfront-viewer-address": "198.51.100.10:46532" }],
    ["only X-Forwarded-For is present", { "x-forwarded-for": TWO_HOP_XFF }],
  ])("writes nothing to stderr when it resolves no IP: %s", (_case, headers) => {
    stderr.mockClear();
    expect(clientIpFromHeaders(new Headers(headers))).toEqual({ ip: "unknown", source: "unknown" });
    expect(stderr).not.toHaveBeenCalled();
  });

  it("writes nothing to stderr when it resolves one", () => {
    clientIpFromHeaders(new Headers({ "x-opsybots-client-ip": "198.51.100.10" }));
    expect(stderr).not.toHaveBeenCalled();
  });
});

describe("the X-Forwarded-For fallback is gone", () => {
  it("no longer exports the hop-count helpers", () => {
    expect(ip).not.toHaveProperty("clientIpFrom");
    expect(ip).not.toHaveProperty("TRUSTED_PROXY_HOPS");
  });

  it("has no client_ip_fallback ops event", () => {
    expect(Object.values(OPS_EVENTS)).not.toContain("client_ip_fallback");
    expect(Object.keys(OPS_EVENTS)).not.toContain("clientIpFallback");
  });
});
