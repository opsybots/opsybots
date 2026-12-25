// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, afterEach, vi } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DASHBOARD_ROOT } from "@/test/source-scan";
import { appUrl } from "./app-url";

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("appUrl (customer-edition C spec 4.7)", () => {
  it("joins a base and a path by concatenation, keeping the base's own path", () => {
    expect(appUrl("/login", "https://dash.example.com/app")).toBe("https://dash.example.com/app/login");
    // The bug it replaces: new URL("/login", base) drops "/app".
    expect(new URL("/login", "https://dash.example.com/app").href).toBe("https://dash.example.com/login");
  });

  it("joins a base with no path", () => {
    expect(appUrl("/login", "https://dash.example.com")).toBe("https://dash.example.com/login");
    expect(appUrl("/findings?severity=high", "https://dash.example.com")).toBe(
      "https://dash.example.com/findings?severity=high",
    );
  });

  it("trims trailing slashes on the base, so it never produces //", () => {
    expect(appUrl("/reports/2026-06-15", "https://dash.example.com/app/")).toBe(
      "https://dash.example.com/app/reports/2026-06-15",
    );
    expect(appUrl("/x", "https://dash.example.com//")).toBe("https://dash.example.com/x");
  });

  it("gives the root of a base with a path as the base alone, and keeps a bare origin's /", () => {
    expect(appUrl("/", "https://dash.example.com/app")).toBe("https://dash.example.com/app");
    expect(appUrl("/", "https://dash.example.com/app/")).toBe("https://dash.example.com/app");
    expect(appUrl("/", "https://dash.example.com")).toBe("https://dash.example.com/");
  });

  it("reads APP_BASE_URL only when no base is passed", () => {
    vi.stubEnv("APP_BASE_URL", "https://dash.example.com/app");
    expect(appUrl("/login")).toBe("https://dash.example.com/app/login");
    expect(appUrl("/login", "https://other.example")).toBe("https://other.example/login");
  });

  // emailLogoUrl("") must stay relative whatever the environment holds (lib/email/layout.test.ts).
  it("uses an explicit empty base as given: no base, whatever APP_BASE_URL says", () => {
    vi.stubEnv("APP_BASE_URL", "https://dash.example.com/app");
    expect(appUrl("/brand/opsybot-email.png", "")).toBe("/brand/opsybot-email.png");
  });

  it("treats an unset or empty APP_BASE_URL as no base, returning the path alone", () => {
    vi.stubEnv("APP_BASE_URL", undefined);
    expect(appUrl("/reports/2026-06-15")).toBe("/reports/2026-06-15");
    vi.stubEnv("APP_BASE_URL", "");
    expect(appUrl("/reports/2026-06-15")).toBe("/reports/2026-06-15");
  });

  it("refuses a path without a leading slash", () => {
    expect(() => appUrl("login", "https://dash.example.com")).toThrow(/starting with "\/"/);
  });

  // A "//host" or "/\host" path is a network-path reference: a browser resolves it to another host,
  // and treats "\" as "/" in an http(s) URL. Refused whatever the base, including none.
  it("refuses a network-path reference, with no base, an empty base and a base with a path", () => {
    for (const bad of ["//evil.example/x", "/\\evil.example/x"]) {
      expect(() => appUrl(bad)).toThrow(/root-relative/);
      expect(() => appUrl(bad, "")).toThrow(/root-relative/);
      expect(() => appUrl(bad, "https://dash.example.com/app")).toThrow(/root-relative/);
    }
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
    expect(() => appUrl(bad)).toThrow(/root-relative/);
    expect(() => appUrl(bad, "")).toThrow(/root-relative/);
    expect(() => appUrl(bad, "https://dash.example.com/app")).toThrow(/root-relative/);
  });

  it("leaves a tab later in the path alone, without cleaning it", () => {
    expect(appUrl("/findings\tx", "https://dash.example.com/app")).toBe(
      "https://dash.example.com/app/findings\tx",
    );
    expect(appUrl("/findings\tx", "")).toBe("/findings\tx");
  });
});

// Spec 4.7: it runs in the jobs bundle, which esbuild builds outside Next, so it imports nothing.
describe("lib/app-url.ts source rules", () => {
  it("imports and requires nothing", () => {
    const src = readFileSync(join(DASHBOARD_ROOT, "lib", "app-url.ts"), "utf8");
    expect(src).not.toMatch(/^\s*import\b/m);
    expect(src).not.toMatch(/^\s*export\s[^;]*\bfrom\s*["']/m);
    expect(src).not.toMatch(/\brequire\(/);
    expect(src).not.toMatch(/\bimport\s*\(/);
  });
});
