// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  RESOURCE_COPY, RESOURCE_COPY_BY_ID, RESOURCE_GROUP_BY_ID, GROUP_HEADINGS,
  purposeFor, groupFor,
} from "./resource-copy";
import { TEMPLATE_RESOURCES } from "./template.generated";

const STANDING = TEMPLATE_RESOURCES.filter((r) => r.kind === "standing");
const SHARED = STANDING.filter((r) => r.agentId === null);

describe("RESOURCE_COPY", () => {
  it("covers exactly the resource types the template declares, in both directions", () => {
    // Bidirectional, in the shape of ACCESS_COPY's own gate: a new resource type with no copy
    // renders a blank sentence, and copy for a type the template no longer declares is prose on
    // the page describing something nobody has.
    const declared = [...new Set(STANDING.map((r) => r.type))].sort();
    expect(Object.keys(RESOURCE_COPY).sort()).toEqual(declared);
  });

  it("gives every shared resource its own sentence when the type sentence names an agent", () => {
    // A shared resource has no agent, so "{agent}" would interpolate to nothing readable.
    const needsOwn = SHARED.filter((r) => (RESOURCE_COPY[r.type] ?? "").includes("{agent}"))
      .map((r) => r.logicalId).sort();
    const has = Object.keys(RESOURCE_COPY_BY_ID).sort();
    expect(has).toEqual(needsOwn);
  });

  it("assigns every shared resource to a purpose group, in both directions", () => {
    expect(Object.keys(RESOURCE_GROUP_BY_ID).sort()).toEqual(SHARED.map((r) => r.logicalId).sort());
  });

  it("leaves no placeholder unfilled on any row the template can declare", () => {
    for (const r of STANDING) {
      const text = purposeFor(r.logicalId, r.type, r.agentId === null ? null : "Cost Watchdog");
      expect(text, r.logicalId).not.toContain("{agent}");
      expect(text.length, r.logicalId).toBeGreaterThan(20);
    }
  });

  it("puts each shared resource where a reader would look for it", () => {
    expect(groupFor("FindingsBucket", "AWS::S3::Bucket", null)).toBe("storage");
    expect(groupFor("ConnectAccountRole", "AWS::IAM::Role", null)).toBe("access");
    expect(groupFor("CodeSigningConfig", "AWS::Lambda::CodeSigningConfig", null)).toBe("access");
    expect(groupFor("EmptyBucketFunction", "AWS::Lambda::Function", null)).toBe("cleanup");
    expect(groupFor("CostWatchdogFunction", "AWS::Lambda::Function", "cost-watchdog")).toBe("agents");
  });

  it("puts an undeclared stray under the agents group rather than inventing a home for it", () => {
    // reconcile names a function it did not expect after the resource, so an unrecognised function
    // under the OpsyBots prefix arrives with an id nothing maps. It is agent-shaped; it is not
    // storage.
    expect(groupFor("acme-mystery", "AWS::Lambda::Function", null)).toBe("agents");
  });

  it("carries no issue references and no em dashes, per the house copy rules", () => {
    // Every string a customer can read on this page, not just the row sentences: the group
    // headings are read FIRST, and used to sit outside this gate.
    const headings = Object.entries(GROUP_HEADINGS).flatMap(
      ([id, h]) => [[`${id}.title`, h.title], [`${id}.blurb`, h.blurb]] as const,
    );
    for (const [id, text] of [
      ...Object.entries(RESOURCE_COPY),
      ...Object.entries(RESOURCE_COPY_BY_ID),
      ...headings,
    ]) {
      expect(text, id).not.toMatch(/#\d+/);
      expect(text, id).not.toContain("—");
      expect(text.length, id).toBeGreaterThan(0);
    }
  });

  it("starts the sentence with a capital when it has no agent name to substitute", () => {
    // "{agent} itself. It wakes on its schedule..." rendered "this agent itself." mid-nowhere.
    // Reachable for any function under the prefix that reconcile reports with no agent.
    const text = purposeFor("acme-mystery", "AWS::Lambda::Function", null);
    expect(text.startsWith("This agent")).toBe(true);
    expect(text).not.toContain("this agent itself");
  });
});
