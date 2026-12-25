// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DASHBOARD_ROOT } from "@/test/source-scan";
import { API_GATEWAY_BASE_PATH, CLIENT_IP_HEADER, appPath, basePath } from "./front-door";

describe("the base path (customer-edition C spec 4.1)", () => {
  it("is /app, the name of the API Gateway stage", () => {
    expect(API_GATEWAY_BASE_PATH).toBe("/app");
    expect(basePath()).toBe("/app");
  });

  it("puts /app in front of a path", () => {
    expect(appPath("/brand/favicon-32.png")).toBe("/app/brand/favicon-32.png");
    expect(appPath("/findings?practice=x&showSuppressed=1")).toBe(
      "/app/findings?practice=x&showSuppressed=1",
    );
  });

  // Next renders <Link href="/"> as "/app", never "/app/"; a "/app/" would get OpenNext's 308.
  it("gives the root as /app, never /app/", () => {
    expect(appPath("/")).toBe("/app");
  });
});

describe("appPath input", () => {
  it("refuses a path without a leading slash", () => {
    expect(() => appPath("findings")).toThrow(/starting with "\/"/);
    expect(() => appPath("")).toThrow(/starting with "\/"/);
  });

  // A "//host" or "/\host" path is a network-path reference: a browser resolves it to another host,
  // and treats "\" as "/" in an http(s) URL.
  it("refuses a network-path reference", () => {
    expect(() => appPath("//evil.example/x")).toThrow(/root-relative/);
    expect(() => appPath("/\\evil.example/x")).toThrow(/root-relative/);
  });

  // URL parsing removes tab, LF and CR before it reads the path, so "/\t/evil.example" resolves to
  // evil.example. The check runs on the path with those removed; the path itself is refused, not
  // cleaned.
  it.each([
    ["a tab", "/\t/evil.example"],
    ["a line feed", "/\n/evil.example"],
    ["a carriage return", "/\r/evil.example"],
    ["a tab before a backslash", "/\t\\evil.example"],
  ])("refuses a network-path reference hidden by %s", (_name, bad) => {
    expect(() => appPath(bad)).toThrow(/root-relative/);
  });

  it("leaves a tab later in the path alone, without cleaning it", () => {
    expect(appPath("/findings\tx")).toBe("/app/findings\tx");
  });
});

describe("CLIENT_IP_HEADER", () => {
  it("is the lowercase header the converter writes", () => {
    expect(CLIENT_IP_HEADER).toBe("x-opsybots-client-ip");
  });
});

// Spec 4.7: the converter imports this module into OpenNext's own bundle, next.config.ts imports
// it, and client components call appPath, so it must import nothing at all, and it reads no
// environment variable, so nothing a build or a runtime sets can move the base path.
describe("lib/front-door.ts source rules", () => {
  const src = readFileSync(join(DASHBOARD_ROOT, "lib", "front-door.ts"), "utf8");

  it("imports and requires nothing", () => {
    expect(src).not.toMatch(/^\s*import\b/m);
    expect(src).not.toMatch(/^\s*export\s[^;]*\bfrom\s*["']/m);
    expect(src).not.toMatch(/\brequire\(/);
    expect(src).not.toMatch(/\bimport\s*\(/);
  });

  it("reads no environment variable", () => {
    expect(src).not.toMatch(/\bprocess\.env\b/);
  });
});
