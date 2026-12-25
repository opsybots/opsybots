// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { agentProfile, AGENT_PROFILE_IDS } from "./agent-profiles";

const TEN = [
  "cost-watchdog", "iam-auditor", "security-scanner", "drift-watcher",
  "reliability-scanner", "performance-scanner", "commitment-scanner",
  "sunset-scanner", "threat-scanner", "quantum-scanner",
];

describe("agentProfile", () => {
  it("has a complete profile for every one of the ten agents", () => {
    for (const id of TEN) {
      const p = agentProfile(id);
      expect(p, `missing profile for ${id}`).not.toBeNull();
      for (const section of ["whatItDoes", "whatItSolves", "howItWorks", "boundaries"] as const) {
        expect(p![section].length, `${id}.${section} empty`).toBeGreaterThan(0);
      }
    }
  });

  it("exposes exactly those ten ids", () => {
    expect([...AGENT_PROFILE_IDS].sort()).toEqual([...TEN].sort());
  });

  it("returns null for an unmapped agent id", () => {
    expect(agentProfile("does-not-exist")).toBeNull();
  });

  it("says the quantum agent is read-only and never claims the account is safe", () => {
    const p = agentProfile("quantum-scanner")!;
    const blob = `${p.whatItDoes} ${p.whatItSolves} ${p.howItWorks} ${p.boundaries}`;
    expect(blob).toContain("never changes a resource it scans");
    expect(blob).toContain("never claims the account is quantum-safe");
    expect(blob.toLowerCase()).not.toContain("quantum-proof");
  });

  it("contains no em dashes in any copy", () => {
    for (const id of TEN) {
      const p = agentProfile(id)!;
      const blob = `${p.whatItDoes} ${p.whatItSolves} ${p.howItWorks} ${p.boundaries}`;
      expect(blob.includes("—"), `${id} has an em dash`).toBe(false);
    }
  });
});
