// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { isActive } from "./is-active";

describe("isActive", () => {
  it("matches the home route only exactly", () => {
    expect(isActive("/", "/")).toBe(true);
    expect(isActive("/findings", "/")).toBe(false);
  });

  it("matches an exact section route", () => {
    expect(isActive("/findings", "/findings")).toBe(true);
  });

  it("matches descendants of a section route", () => {
    expect(isActive("/agents/cost-watchdog", "/agents/cost-watchdog")).toBe(true);
    expect(isActive("/agents/cost-watchdog/runs/abc", "/agents/cost-watchdog")).toBe(true);
  });

  it("does not match a sibling that merely shares a prefix", () => {
    expect(isActive("/findingsX", "/findings")).toBe(false);
  });

  describe("exclude", () => {
    it("yields a descendant route to the entry that owns it", () => {
      expect(isActive("/settings/profile", "/settings", { exclude: ["/settings/profile"] })).toBe(
        false,
      );
    });

    it("still matches the route itself and its other descendants", () => {
      expect(isActive("/settings", "/settings", { exclude: ["/settings/profile"] })).toBe(true);
      expect(
        isActive("/settings/workspace", "/settings", { exclude: ["/settings/profile"] }),
      ).toBe(true);
    });

    it("yields the excluded route's own descendants too", () => {
      expect(
        isActive("/settings/profile/edit", "/settings", { exclude: ["/settings/profile"] }),
      ).toBe(false);
    });

    it("does not yield a sibling that merely shares the excluded prefix", () => {
      expect(isActive("/settings/profileX", "/settings", { exclude: ["/settings/profile"] })).toBe(
        true,
      );
    });
  });
});

describe("isActive with match", () => {
  /** Fleet owns /agents/[id] now that no rail entry points at /agents itself. */
  it("activates an entry for a route it does not prefix", () => {
    expect(isActive("/agents/cost-watchdog", "/fleet", { match: ["/agents"] })).toBe(true);
  });

  it("activates for deeper descendants of a matched prefix", () => {
    expect(isActive("/agents/cost-watchdog/runs", "/fleet", { match: ["/agents"] })).toBe(true);
    expect(isActive("/agents/cost-watchdog/suppressions", "/fleet", { match: ["/agents"] })).toBe(
      true,
    );
  });

  it("still activates for its own href", () => {
    expect(isActive("/fleet", "/fleet", { match: ["/agents"] })).toBe(true);
  });

  it("does not activate for an unrelated route", () => {
    expect(isActive("/findings", "/fleet", { match: ["/agents"] })).toBe(false);
  });

  /** A match prefix must not swallow a sibling that merely shares a string prefix. */
  it("does not activate on a lookalike prefix", () => {
    expect(isActive("/agents-archive", "/fleet", { match: ["/agents"] })).toBe(false);
  });

  it("exclude still wins over match", () => {
    expect(
      isActive("/agents/cost-watchdog", "/fleet", {
        match: ["/agents"],
        exclude: ["/agents/cost-watchdog"],
      }),
    ).toBe(false);
  });
});
