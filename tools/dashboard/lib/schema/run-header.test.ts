// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { AgentRun, RunHeader } from "./findings";

function doc(findings: unknown[] = []) {
  return {
    schema_version: "1.0",
    agent_id: "threat-scanner",
    agent_version: "0.15.0",
    run_id: "01J",
    run_started_at: "2026-07-01T00:00:00Z",
    run_completed_at: "2026-07-01T00:01:00Z",
    run_status: "success",
    run_error: null,
    scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
    summary: {
      findings_count: findings.length,
      severity_counts: { critical: 1, high: 2, medium: 3, low: 4, info: 5 },
      headline: "h",
    },
    metrics: { tokens_input: 1, tokens_output: 2, model_cost_usd: 0.1, duration_seconds: 3 },
    findings,
  };
}

const finding = {
  finding_id: "f1",
  severity: "high",
  title: "t",
  description: "d",
  resource: { type: "AWS::EC2::Instance", ids: ["i-1"], region: "us-east-1", total_count: 1 },
  evidence: { query: null, raw: null, s3_ref: null },
  recommendation: {
    summary: "s",
    estimated_impact_usd_monthly: 1,
    confidence: "high",
    action_type: "manual_review",
  },
  tags: [],
  metadata: null,
};

describe("RunHeader", () => {
  it("accepts every document AgentRun accepts", () => {
    for (const d of [doc(), doc([finding]), doc([finding, finding])]) {
      expect(AgentRun.safeParse(d).success).toBe(true);
      expect(RunHeader.safeParse(d).success).toBe(true);
    }
  });

  it("drops the findings key rather than carrying it through", () => {
    const parsed = RunHeader.parse(doc([finding]));
    expect("findings" in parsed).toBe(false);
  });

  it("still validates the header fields it keeps", () => {
    const bad = { ...doc(), summary: { findings_count: "not-a-number", severity_counts: {}, headline: "h" } };
    expect(RunHeader.safeParse(bad).success).toBe(false);
  });

  it("does not validate findings, so a malformed finding still parses as a header", () => {
    // This is the whole point of the tier: a header read must not pay to validate findings.
    const withGarbage = { ...doc(), findings: [{ nonsense: true }] };
    expect(AgentRun.safeParse(withGarbage).success).toBe(false);
    expect(RunHeader.safeParse(withGarbage).success).toBe(true);
  });

  it("carries a check's unread map through, and leaves it undefined when absent", () => {
    const check = { name: "s3_versioning", status: "error", findings_count: 0 };
    const withUnread = {
      ...doc(),
      checks: [{ ...check, error_kind: "AccessDenied", unread: { "s3:GetBucketVersioning": 3 } }],
    };
    const without = { ...doc(), checks: [check] };
    expect(RunHeader.parse(withUnread).checks?.[0]?.unread).toEqual({ "s3:GetBucketVersioning": 3 });
    expect(RunHeader.parse(without).checks?.[0]?.unread).toBeUndefined();
  });
});
