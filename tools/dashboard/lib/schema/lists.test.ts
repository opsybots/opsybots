// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { z } from "zod";
import { AgentRun } from "./findings";
import { countsByName, listOf, listOfText } from "./lists";
import { SuppressionFile } from "./suppressions";

describe("listOf", () => {
  const items = listOf(z.object({ a: z.string(), n: z.number().default(1) }), 3);

  it("reads a good list, defaults included", () => {
    expect(items.parse([{ a: "x" }, { a: "y", n: 2 }])).toEqual([{ a: "x", n: 1 }, { a: "y", n: 2 }]);
  });

  it("names the first bad item, and only that one", () => {
    const { error } = items.safeParse([{ a: "x" }, {}, {}]);
    expect(error!.issues.map((i) => i.path)).toEqual([[1, "a"]]);
  });

  it("refuses a list that is too long, or is not one", () => {
    expect(items.safeParse([{ a: "1" }, { a: "2" }, { a: "3" }, { a: "4" }]).success).toBe(false);
    for (const v of [null, {}, "x"]) expect(items.safeParse(v).success).toBe(false);
  });
});

it("reads text and counts, and refuses anything else", () => {
  expect(listOfText(2).parse(["a", "b"])).toEqual(["a", "b"]);
  for (const v of [["a", 1], ["a", "b", "c"], "a", null]) expect(listOfText(2).safeParse(v).success).toBe(false);
  expect(countsByName.parse({ "s3:GetObject": 2 })).toEqual({ "s3:GetObject": 2 });
  expect(countsByName.parse({})).toEqual({});
  for (const v of [{ a: "2" }, { a: 1.5 }, [1], null]) expect(countsByName.safeParse(v).success).toBe(false);
});

// The file is the connected account's own. Zod describes every problem it finds, so one small file full
// of them took hundreds of megabytes to refuse, in the process that writes every account's brief.
describe("a file full of mistakes", () => {
  const run = {
    schema_version: "1.0", agent_id: "a", agent_version: "1", run_id: "r", run_started_at: "s", run_completed_at: "c",
    run_status: "success", scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
    summary: { findings_count: 0, severity_counts: {}, headline: "h" },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 }, findings: [] as unknown[],
  };
  const finding = {
    finding_id: "f", severity: "high", title: "t", description: "d", resource: { type: "t", ids: ["i"] }, evidence: {},
    recommendation: { summary: "s", confidence: "high", action_type: "manual_review" }, tags: [],
  };
  const bad = (n: number) => Array.from({ length: n }, () => ({}));
  const many = Object.fromEntries(Array.from({ length: 5_000 }, (_, i) => [`k${i}`, "x"]));

  it.each([
    ["findings", { ...run, findings: bad(9_000) }],
    ["checks", { ...run, checks: bad(900) }],
    ["resource ids", { ...run, findings: [{ ...finding, resource: { type: "t", ids: Array(9_000).fill(0) } }] }],
    ["tags", { ...run, findings: [{ ...finding, tags: Array(900).fill(0) }] }],
    ["refused reads", { ...run, checks: [{ name: "c", status: "pass", unread: many }] }],
    ["contract violations", { ...run, contract_violations: many }],
  ])("is refused in a few words: %s", (_name, file) => {
    const { error } = AgentRun.safeParse(file);
    expect(error!.issues.length).toBeLessThan(20);
  });

  it("holds for a suppressions file too", () => {
    const { error } = SuppressionFile.safeParse({ suppressions: bad(9_000) });
    expect(error!.issues.length).toBeLessThan(20);
  });

  it("still reads the good one", () => {
    expect(AgentRun.parse({ ...run, findings: [finding] }).findings).toHaveLength(1);
  });
});
