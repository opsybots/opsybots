// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it, expect } from "vitest";
import {
  aggregateContractViolations,
  RULE_KIND,
  THREAT_SCANNER_LLM_REVIEW_CAP,
} from "./contract-violations";
import type { RunHeader } from "@/lib/schema/findings";

let seq = 0;

function makeRun(overrides: {
  agentId?: string;
  findingsCount?: number;
  // Required, no implicit default: null and undefined are both meaningful test inputs (both
  // mean "no review to check" per the code's `== null` check) and must never be confused with
  // "the caller forgot to specify it, default to {}".
  contractViolations: Record<string, number> | null | undefined;
}): RunHeader {
  seq += 1;
  const findings_count = overrides.findingsCount ?? 10;
  return {
    schema_version: "1.0",
    agent_id: overrides.agentId ?? "cost-watchdog",
    agent_version: "0.16.0",
    run_id: `run-${seq}`,
    run_started_at: "2026-07-01T00:00:00Z",
    run_completed_at: "2026-07-01T00:05:00Z",
    run_status: "success",
    run_error: null,
    contract_violations: overrides.contractViolations,
    scope: { aws_account_id: "111111111111", aws_region: "us-east-1", environment: "prod" },
    summary: {
      findings_count,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      headline: "test run",
    },
    metrics: { tokens_input: 1, tokens_output: 1, model_cost_usd: 0, duration_seconds: 1 },
  };
}

function ruleRow(summary: ReturnType<typeof aggregateContractViolations>, agentId: string, rule: string) {
  const agent = summary.agents.find((a) => a.agentId === agentId);
  expect(agent, `expected an agent entry for ${agentId}`).toBeDefined();
  const row = agent!.rules.find((r) => r.rule === rule);
  expect(row, `expected a rule row for ${rule}`).toBeDefined();
  return row!;
}

describe("aggregateContractViolations", () => {
  it("applies the per-finding denominator to severity-out-of-band, not the per-run denominator", () => {
    const runs = [
      makeRun({ findingsCount: 10, contractViolations: { "severity-out-of-band": 1 } }),
      makeRun({ findingsCount: 20, contractViolations: {} }),
    ];
    const summary = aggregateContractViolations(runs);
    const row = ruleRow(summary, "cost-watchdog", "severity-out-of-band");
    // Denominator is the SUMMED reviewed-finding count (10 + 20 = 30), never the run count (2).
    expect(row.denominator).toBe(30);
    expect(row.count).toBe(1);
  });

  it("applies the per-run denominator to narrative-numeric-claim, not the per-finding denominator", () => {
    const runs = [
      makeRun({ findingsCount: 500, contractViolations: { "narrative-numeric-claim": 1 } }),
      makeRun({ findingsCount: 500, contractViolations: {} }),
      makeRun({ findingsCount: 500, contractViolations: {} }),
    ];
    const summary = aggregateContractViolations(runs);
    const row = ruleRow(summary, "cost-watchdog", "narrative-numeric-claim");
    // Denominator is the INCLUDED run count (3), never the summed findings (1500).
    expect(row.denominator).toBe(3);
    expect(row.count).toBe(1);
  });

  it("excludes a null contract_violations run from both the run count and the finding count", () => {
    const runs = [
      makeRun({ findingsCount: 100, contractViolations: { "severity-out-of-band": 1 } }),
      makeRun({ findingsCount: 999, contractViolations: null }), // must not enter either denominator
    ];
    const summary = aggregateContractViolations(runs);
    const agent = summary.agents.find((a) => a.agentId === "cost-watchdog")!;
    expect(agent.runCount).toBe(1);
    expect(agent.reviewedFindings).toBe(100);
    expect(summary.skippedNullRuns).toBe(1);
    expect(summary.totalRunsSeen).toBe(2);
  });

  it("includes a {} contract_violations run in both denominators", () => {
    const runs = [makeRun({ findingsCount: 42, contractViolations: {} })];
    const summary = aggregateContractViolations(runs);
    const agent = summary.agents.find((a) => a.agentId === "cost-watchdog")!;
    expect(agent.runCount).toBe(1);
    expect(agent.reviewedFindings).toBe(42);
    expect(summary.skippedNullRuns).toBe(0);
  });

  it("caps threat-scanner's per-finding denominator at the LLM review cap, not the raw findings_count", () => {
    const runs = [
      makeRun({
        agentId: "threat-scanner",
        findingsCount: 500,
        contractViolations: { "unknown-finding-id": 2 },
      }),
    ];
    const summary = aggregateContractViolations(runs);
    const agent = summary.agents.find((a) => a.agentId === "threat-scanner")!;
    expect(agent.reviewedFindings).toBe(THREAT_SCANNER_LLM_REVIEW_CAP);
    const row = ruleRow(summary, "threat-scanner", "unknown-finding-id");
    expect(row.denominator).toBe(THREAT_SCANNER_LLM_REVIEW_CAP);
  });

  it("does not cap a non-threat-scanner agent's reviewed-finding count", () => {
    const runs = [makeRun({ agentId: "cost-watchdog", findingsCount: 500, contractViolations: {} })];
    const summary = aggregateContractViolations(runs);
    const agent = summary.agents.find((a) => a.agentId === "cost-watchdog")!;
    expect(agent.reviewedFindings).toBe(500);
  });

  it("omits an agent whose runs are all null contract_violations", () => {
    const runs = [
      makeRun({ agentId: "drift-watcher", contractViolations: null }),
      makeRun({ agentId: "drift-watcher", contractViolations: undefined }),
      makeRun({ agentId: "cost-watchdog", contractViolations: {} }),
    ];
    const summary = aggregateContractViolations(runs);
    expect(summary.agents.map((a) => a.agentId)).toEqual(["cost-watchdog"]);
    expect(summary.skippedNullRuns).toBe(2);
  });

  it("throws on an unrecognized rule key rather than guessing its denominator", () => {
    const runs = [makeRun({ contractViolations: { "some-new-rule": 1 } })];
    expect(() => aggregateContractViolations(runs)).toThrow(/unrecognized rule/);
  });

  it.each([
    "severity-above-finding-ceiling",
    "finding-dropped",
    "severity-pinned-finding",
    "recommendation-numeric-claim",
    "recommendation-em-dash",
    "resource-ids-foreign-service",
  ])(
    "recognizes %s as a per-finding rule, not an unrecognized one",
    (rule) => {
      const runs = [
        makeRun({ findingsCount: 10, contractViolations: { [rule]: 1 } }),
        makeRun({ findingsCount: 20, contractViolations: {} }),
      ];
      const summary = aggregateContractViolations(runs);
      const row = ruleRow(summary, "cost-watchdog", rule);
      // Same denominator shape as severity-out-of-band: summed reviewed findings (30), not runs (2).
      expect(row.kind).toBe("per-finding");
      expect(row.denominator).toBe(30);
      expect(row.count).toBe(1);
    },
  );

  it("reports an agent-with-no-qualifying-runs summary as empty, not a zero-filled row", () => {
    const summary = aggregateContractViolations([makeRun({ contractViolations: null })]);
    expect(summary.agents).toEqual([]);
  });
});

/**
 * RULE_KIND is a hand-maintained copy of a list that lives in Python, and aggregation THROWS on
 * a rule id it does not recognise rather than guessing a denominator. That is the right failure
 * direction, but it means a rule added to the contract and not mirrored here does not degrade
 * this roll-up, it crashes it, the first time a real run carries the new rule.
 *
 * output_contract.py's CONTRACT_RULES is the enumeration; this reads it directly so the two
 * sides cannot drift.
 */
describe("RULE_KIND against the Python contract", () => {
  // import.meta.url, not __dirname: these tests run as ESM under vitest.
  const CONTRACT_PATH = resolve(
    dirname(fileURLToPath(import.meta.url)),
    "../../../shared/opsybots_agents/src/opsybots_agents/output_contract.py",
  );

  function pythonContractRules(): string[] {
    const source = readFileSync(CONTRACT_PATH, "utf8");
    // Anchored to a line start (and /m) so a MENTION of CONTRACT_RULES in a comment cannot be
    // mistaken for the declaration. Unanchored, the match began at the first prose reference and
    // ran to the next `=`, capturing whichever frozenset happened to follow.
    const block = source.match(/^CONTRACT_RULES[^=]*=\s*frozenset\(\s*\{([\s\S]*?)\}\s*\)/m);
    if (!block) throw new Error(`could not find CONTRACT_RULES in ${CONTRACT_PATH}`);
    return [...block[1]!.matchAll(/"([^"]+)"/g)].map((m) => m[1]!);
  }

  it("finds the Python rule list", () => {
    // Everything below is vacuous if the parse returns nothing.
    expect(pythonContractRules().length).toBeGreaterThan(5);
  });

  it("classifies every rule the contract can record", () => {
    const missing = pythonContractRules().filter((rule) => !(rule in RULE_KIND));
    expect(
      missing,
      `output_contract.py can record ${missing.join(", ")}, which RULE_KIND does not classify. ` +
        "A real run carrying one of these would throw in aggregateContractViolations.",
    ).toEqual([]);
  });

  it("classifies no rule the contract cannot record", () => {
    const rules = new Set(pythonContractRules());
    const orphans = Object.keys(RULE_KIND).filter((rule) => !rules.has(rule));
    expect(orphans, "RULE_KIND classifies rules the contract no longer records").toEqual([]);
  });
});
