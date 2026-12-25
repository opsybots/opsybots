// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { availableRegions, filterRuns, sortByStartedDesc } from "./runs";
import type { AgentRun, RunStatus } from "./schema/findings";

function run(over: {
  run_id: string;
  aws_region?: string;
  run_status?: RunStatus;
  run_started_at?: string;
}): AgentRun {
  return {
    schema_version: "1.0",
    agent_id: "cost-watchdog",
    agent_version: "1.0.0",
    run_id: over.run_id,
    run_started_at: over.run_started_at ?? "2026-05-01T00:00:00Z",
    run_completed_at: "2026-05-01T00:01:00Z",
    run_status: over.run_status ?? "success",
    run_error: null,
    scope: {
      aws_account_id: "111111111111",
      aws_region: over.aws_region ?? "us-east-1",
      environment: "prod",
    },
    summary: {
      findings_count: 0,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      headline: "h",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
    findings: [],
  };
}

describe("availableRegions", () => {
  it("returns unique regions sorted ascending", () => {
    const runs = [
      run({ run_id: "1", aws_region: "us-west-2" }),
      run({ run_id: "2", aws_region: "us-east-1" }),
      run({ run_id: "3", aws_region: "us-west-2" }),
    ];
    expect(availableRegions(runs)).toEqual(["us-east-1", "us-west-2"]);
  });
  it("returns [] for no runs", () => {
    expect(availableRegions([])).toEqual([]);
  });
});

describe("filterRuns", () => {
  const runs = [
    run({ run_id: "1", aws_region: "us-east-1", run_status: "success" }),
    run({ run_id: "2", aws_region: "us-west-2", run_status: "partial" }),
    run({ run_id: "3", aws_region: "us-east-1", run_status: "failure" }),
  ];
  it("no filters → all runs unchanged", () => {
    expect(filterRuns(runs, {}).map((r) => r.run_id)).toEqual(["1", "2", "3"]);
  });
  it("region only", () => {
    expect(filterRuns(runs, { region: "us-east-1" }).map((r) => r.run_id)).toEqual(["1", "3"]);
  });
  it("status only", () => {
    expect(filterRuns(runs, { status: "partial" }).map((r) => r.run_id)).toEqual(["2"]);
  });
  it("region and status together", () => {
    expect(
      filterRuns(runs, { region: "us-east-1", status: "failure" }).map((r) => r.run_id),
    ).toEqual(["3"]);
  });
  it("no match → empty", () => {
    expect(filterRuns(runs, { region: "eu-west-1" })).toEqual([]);
  });
});

describe("sortByStartedDesc", () => {
  it("orders newest first and does not mutate the input array", () => {
    const input = [
      run({ run_id: "old", run_started_at: "2026-01-01T00:00:00Z" }),
      run({ run_id: "new", run_started_at: "2026-05-01T00:00:00Z" }),
      run({ run_id: "mid", run_started_at: "2026-03-01T00:00:00Z" }),
    ];
    const sorted = sortByStartedDesc(input);
    expect(sorted.map((r) => r.run_id)).toEqual(["new", "mid", "old"]);
    expect(input.map((r) => r.run_id)).toEqual(["old", "new", "mid"]);
  });
  it("returns [] for no runs", () => {
    expect(sortByStartedDesc([])).toEqual([]);
  });
});
