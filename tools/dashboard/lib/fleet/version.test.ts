// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { compareVersions, type VersionState } from "./version";

describe("compareVersions", () => {
  it("returns 'current' when deployed equals latest", () => {
    expect(compareVersions("v0.6.0", "v0.6.0")).toBe("current");
  });
  it("returns 'outdated' when deployed is behind latest", () => {
    expect(compareVersions("v0.5.0", "v0.6.0")).toBe("outdated");
    expect(compareVersions("v0.3.0", "v0.6.0")).toBe("outdated");
    expect(compareVersions("v0.6.0", "v0.10.0")).toBe("outdated"); // numeric, not lexical
  });
  it("returns 'current' when deployed is somehow ahead of latest (never prompt a downgrade)", () => {
    expect(compareVersions("v0.7.0", "v0.6.0")).toBe("current");
  });
  it("returns 'unknown' for a null/missing or unparseable deployed version", () => {
    const cases: (string | null)[] = [null, "", "demo", "latest", "vX.Y.Z"];
    for (const c of cases) expect(compareVersions(c, "v0.6.0")).toBe("unknown" satisfies VersionState);
  });
  it("reads a canary build as its release line (vX.Y.Z-main.<sha7>)", () => {
    expect(compareVersions("v0.35.0-main.abc1234", "v0.35.0")).toBe("current");
    expect(compareVersions("v0.36.0-main.abc1234", "v0.35.0")).toBe("current");
    expect(compareVersions("v0.34.0-main.abc1234", "v0.35.0")).toBe("outdated");
  });
  it("accepts no other suffix", () => {
    for (const c of ["v0.35.0-rc.1", "v0.35.0-main.ABC1234", "v0.35.0-main.abc12", "v0.35.0-main"]) {
      expect(compareVersions(c, "v0.35.0")).toBe("unknown");
    }
  });
});
