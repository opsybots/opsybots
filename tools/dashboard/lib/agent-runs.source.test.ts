// SPDX-License-Identifier: Apache-2.0
// A separate file from agent-runs.wiring.test.ts on purpose: that file mocks @/lib/aws/s3 wholesale
// (hoisted vi.mock), and this test needs the REAL fetchRunHeaders (the ctx.source branch of
// lib/aws/s3.ts) to exercise the actual RunHeader.parse call, not a stand-in for it. Mixing a
// module-wide mock into the same file as a real-module test would either fight the hoisted mock
// or require vi.doMock + resetModules, which this codebase avoids (see the doMock-persists-across-
// tests gotcha).
import { describe, it, expect } from "vitest";
import { loadAgents } from "./agent-runs";
import { emptySource } from "@/lib/aws/source";
import type { AccountContext } from "@/lib/aws/client";
import type { AgentRun } from "@/lib/schema/findings";
import type { RunKeyMeta } from "@/lib/aws/s3";

function fullRunWithFindings(): AgentRun {
  return {
    schema_version: "1.0",
    agent_id: "agent-a",
    agent_version: "1.0.0",
    run_id: "r1",
    run_started_at: "2026-07-20T00:00:00Z",
    run_completed_at: "2026-07-20T00:05:00Z",
    run_status: "success",
    scope: { aws_account_id: "123456789012", aws_region: "us-east-1", environment: "demo" },
    summary: {
      findings_count: 1,
      severity_counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      headline: "1 finding",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 1 },
    findings: [
      {
        finding_id: "f1",
        severity: "high",
        title: "Body a header-tier caller must never see",
        description: "Finding body text that must not leak into a header-tier result.",
        resource: { type: "s3:bucket", ids: ["bucket-1"] },
        evidence: {},
        recommendation: { summary: "fix it", confidence: "high", action_type: "manual_review" },
        tags: [],
      },
    ],
  };
}

describe("loadAgents against a ctx.source (fixture) context", () => {
  it("parses ctx.source runs through RunHeader, so findings never reach the header tier", async () => {
    const keyMeta: RunKeyMeta = {
      agent_id: "agent-a",
      account_id: null,
      run_id: "r1",
      key: "agent_id=agent-a/year=2026/month=07/day=20/run_id=r1.json",
      year: "2026",
      month: "07",
      day: "20",
      size: 1,
      last_modified: new Date("2026-07-20T00:00:00Z"),
    };
    const source = {
      ...emptySource(),
      async listAgentIds() {
        return ["agent-a"];
      },
      async listRunKeys() {
        return [keyMeta];
      },
      async fetchRuns() {
        return [fullRunWithFindings()];
      },
      async describeAgentLambda() {
        return { exists: true, function_name: "agent-a", regions: "us-east-1" };
      },
    };
    const ctx: AccountContext = {
      accountId: "demo",
      label: "demo",
      region: "us-east-1",
      resourcePrefix: "demo",
      bucket: "demo-bucket",
      clients: {} as any,
      source,
    };

    const result = await loadAgents(ctx);

    expect(result).toHaveLength(1);
    const header = result[0]!.region_runs[0] as unknown as Record<string, unknown>;
    expect(header).toBeDefined();
    expect("findings" in header).toBe(false);
    expect(header.findings).toBeUndefined();
  });
});
