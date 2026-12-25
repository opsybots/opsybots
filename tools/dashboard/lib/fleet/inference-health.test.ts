// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { inferenceFindingFor } from "./inference-health";

const eu = { accountRegion: "eu-west-1" };

describe("inferenceFindingFor", () => {
  it("finds nothing when runs were reviewed and the brief stayed in geography", () => {
    expect(inferenceFindingFor({ ...eu, runStatuses: ["reviewed", "reviewed"], briefModelId: "eu.anthropic.claude-sonnet-4-6" })).toBeNull();
  });

  it("reports un-reviewed findings when runs fell back", () => {
    const f = inferenceFindingFor({ ...eu, runStatuses: ["fallback", "fallback"], briefModelId: "eu.anthropic.claude-sonnet-4-6" });
    expect(f?.kind).toBe("runs_unreviewed");
  });

  it("reports a cross-geography brief when the recorded model id is not the account's geography", () => {
    const f = inferenceFindingFor({ ...eu, runStatuses: ["reviewed"], briefModelId: "us.anthropic.claude-sonnet-4-6" });
    expect(f?.kind).toBe("brief_left_geography");
  });

  it("does NOT flag a us. brief for a US account", () => {
    // us. IS that account's geography. Flagging it would cry wolf at most of the fleet.
    expect(inferenceFindingFor({ accountRegion: "us-east-1", runStatuses: ["reviewed"], briefModelId: "us.anthropic.claude-sonnet-4-6" })).toBeNull();
  });

  it("says nothing when provenance is absent", () => {
    // Every run written before the in-region change has no llm_status. Absent means unknown, and
    // reporting "unreviewed" for a year of historical runs would be false.
    expect(inferenceFindingFor({ ...eu, runStatuses: [null, null], briefModelId: null })).toBeNull();
  });

  it("ignores a disabled agent", () => {
    expect(inferenceFindingFor({ ...eu, runStatuses: ["disabled", "reviewed"], briefModelId: "eu.anthropic.claude-sonnet-4-6" })).toBeNull();
  });

  it("does not report a fallback that sits alongside a run Bedrock DID review", () => {
    // One reviewed run proves the credentials are accepted, so the fallback is transient or
    // agent-specific. Badging the account for it would blame access for a throttle.
    expect(inferenceFindingFor({ ...eu, runStatuses: ["fallback", "reviewed"], briefModelId: "eu.anthropic.claude-sonnet-4-6" })).toBeNull();
  });

  it("names the account's own region, so the remediation links the right console", () => {
    const f = inferenceFindingFor({ ...eu, runStatuses: ["fallback"], briefModelId: null });
    expect(f?.region).toBe("eu-west-1");
    // Passive detection has a consequence, never an error object, so it cannot tell an ungranted
    // model from a missing IAM permission. unknown_denial names both, which is the honest answer.
    expect(f?.cause).toBe("unknown_denial");
  });

  it("judges nothing for a region this product claims no geography for", () => {
    // ca-central-1 has no geo profile, so there is no in-geography model id to compare against
    // and "left geography" would be meaningless rather than false.
    expect(
      inferenceFindingFor({ accountRegion: "ca-central-1", runStatuses: ["reviewed"], briefModelId: "us.anthropic.claude-sonnet-4-6" }),
    ).toBeNull();
  });

  it("reports the un-reviewed runs first when both are true, since one fix clears both", () => {
    const f = inferenceFindingFor({ ...eu, runStatuses: ["fallback"], briefModelId: "us.anthropic.claude-sonnet-4-6" });
    expect(f?.kind).toBe("runs_unreviewed");
  });
});
