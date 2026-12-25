// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { AgentRun, RunHeader, CheckResult } from "./findings";

const RUN = {
  schema_version: "1.0",
  agent_id: "security-scanner",
  agent_version: "0.32.0",
  run_id: "01J",
  run_started_at: "2026-09-06T00:00:00Z",
  run_completed_at: "2026-09-06T00:01:00Z",
  run_status: "success",
  scope: { aws_account_id: "0", aws_region: "us-east-1", environment: "prod" },
  summary: {
    findings_count: 0,
    severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    headline: "h",
  },
  metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 1 },
  findings: [],
};

describe("CheckResult", () => {
  it("parses a check", () => {
    const c = CheckResult.parse({ name: "cloudtrail_posture", status: "pass" });
    expect(c.findings_count).toBe(0);
  });

  it("rejects a status the agent cannot emit", () => {
    expect(() => CheckResult.parse({ name: "x", status: "skipped" })).toThrow();
  });

  it("round-trips error_kind on error checks", () => {
    const c = CheckResult.parse({
      name: "iam_mfa_device",
      status: "error",
      error_kind: "AccessDeniedException",
    });
    expect(c.error_kind).toBe("AccessDeniedException");
  });
});

describe("AgentRun.checks", () => {
  it("is undefined on a run written before the field existed", () => {
    expect(AgentRun.parse(RUN).checks).toBeUndefined();
  });

  it("distinguishes an empty list from an absent one", () => {
    expect(AgentRun.parse({ ...RUN, checks: [] }).checks).toEqual([]);
  });

  it("preserves null, the on-the-wire form of Python's None (agent has no answer)", () => {
    // When the agent wrote the checks field but cannot determine a plan, it returns None,
    // which pydantic encodes as "checks": null in the JSON. This is distinct from both
    // absent (predates v0.32.0) and [] (agent has no scan plan, like drift-watcher).
    expect(AgentRun.parse({ ...RUN, checks: null }).checks).toBe(null);
  });

  it("survives into the header tier, which is what the Overview reads", () => {
    const header = RunHeader.parse({
      ...RUN,
      checks: [{ name: "c1", status: "fail", findings_count: 2, worst_severity: "high" }],
    });
    expect(header.checks?.[0]?.worst_severity).toBe("high");
  });
});

describe("RunHeader.checks", () => {
  it("is undefined on a run written before the field existed", () => {
    expect(RunHeader.parse(RUN).checks).toBeUndefined();
  });

  it("distinguishes an empty list from an absent one at the header tier", () => {
    expect(RunHeader.parse({ ...RUN, checks: [] }).checks).toEqual([]);
  });
});
