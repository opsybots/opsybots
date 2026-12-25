// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { AgentRun } from "@/lib/schema/findings";
import { RunHeader } from "@/components/run-header";

const base = {
  schema_version: "1.0",
  agent_id: "cost-watchdog",
  agent_version: "0.16.0",
  run_id: "01J000000000000000000000",
  run_started_at: "2026-07-30T00:00:00Z",
  run_completed_at: "2026-07-30T00:01:00Z",
  run_status: "success",
  scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
  summary: {
    findings_count: 0,
    severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    headline: "No findings",
  },
  metrics: { tokens_input: 1, tokens_output: 1, model_cost_usd: 0, duration_seconds: 1 },
  findings: [],
};

function header(violations: Record<string, number> | undefined) {
  return renderToStaticMarkup(
    RunHeader({
      agentId: "cost-watchdog",
      run: AgentRun.parse({ ...base, contract_violations: violations }),
      displayName: "Cost Watchdog",
      canSuppress: false,
    }),
  );
}

describe("contract_violations", () => {
  it("parses a counts map", () => {
    const run = AgentRun.parse({ ...base, contract_violations: { "narrative-count": 2 } });
    expect(run.contract_violations).toEqual({ "narrative-count": 2 });
  });

  it("parses an absent field as undefined, so pre-v0.16.0 runs still load", () => {
    expect(AgentRun.parse(base).contract_violations).toBeUndefined();
  });

  it("parses an explicit empty object, which means the contract ran clean", () => {
    expect(AgentRun.parse({ ...base, contract_violations: {} }).contract_violations).toEqual({});
  });

  it("renders nothing for a clean run", () => {
    expect(header({})).not.toContain("output contract");
  });

  it("renders a muted line when a rule fired", () => {
    expect(header({ "narrative-count": 2 })).toContain("narrative-count 2");
  });
});
