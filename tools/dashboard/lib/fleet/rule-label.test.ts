// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { ruleDiscriminators } from "./rule-label";
import type { AgentRuleView } from "./health";

function rule(name: string): AgentRuleView {
  return { name, scheduleExpression: "cron(0 15 ? * MON *)", enabled: true };
}

describe("ruleDiscriminators", () => {
  /**
   * The bug this exists for: a multi-region agent has one EventBridge rule per region, all
   * sharing a cron, so the schedule cell rendered three identical "weekly (Mon)" lines with
   * nothing to tell them apart. In edit mode that is three indistinguishable dropdowns.
   */
  it("returns the distinguishing suffix for one rule per region", () => {
    const rules = [
      rule("example-performance-scanner-sa-east-1"),
      rule("example-performance-scanner-us-east-1"),
      rule("example-performance-scanner-us-east-2"),
    ];
    expect(ruleDiscriminators(rules)).toEqual(["sa-east-1", "us-east-1", "us-east-2"]);
  });

  /** A single rule needs no discriminator: "weekly (Mon)" already says everything, and appending
   *  the suffix would add noise to the common case (and read oddly for the account-global agents,
   *  whose only rule is named "<prefix>-<agent>-weekly"). */
  it("returns no discriminator when there is only one rule", () => {
    expect(ruleDiscriminators([rule("example-commitment-scanner-weekly")])).toEqual([null]);
  });

  it("returns no discriminators for an empty list", () => {
    expect(ruleDiscriminators([])).toEqual([]);
  });

  /** Falls back to the whole name rather than inventing a label when the rules share no common
   *  prefix, so the cell still distinguishes them instead of rendering identical rows. */
  it("falls back to the full name when the rules share no common prefix", () => {
    const rules = [rule("alpha-rule"), rule("beta-rule")];
    expect(ruleDiscriminators(rules)).toEqual(["alpha-rule", "beta-rule"]);
  });

  /** The suffix is whatever distinguishes the siblings, not specifically a region: the naming
   *  convention differs between regional agents ("-us-east-1") and account-global ones
   *  ("-weekly"), so this must not claim to parse a region out of a name. */
  it("handles a mixed suffix vocabulary without pretending it is a region", () => {
    const rules = [rule("p-agent-weekly"), rule("p-agent-us-east-1")];
    expect(ruleDiscriminators(rules)).toEqual(["weekly", "us-east-1"]);
  });

  it("trims a leading separator left by the common prefix", () => {
    const rules = [rule("p-agent-a"), rule("p-agent-b")];
    expect(ruleDiscriminators(rules)).toEqual(["a", "b"]);
  });
});
