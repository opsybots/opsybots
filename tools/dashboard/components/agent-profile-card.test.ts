// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { AgentProfileCard } from "./agent-profile-card";
import { buildAgentView } from "@/lib/pillars";
import { UNVERIFIED_NOTE as NOTE } from "@/lib/check-coverage";

// renderToStaticMarkup escapes the apostrophe.
const UNVERIFIED_NOTE = NOTE.replace("'", "&#x27;");
import type { AgentRun, CheckResult } from "@/lib/schema/findings";

function makeRun(checks: CheckResult[] | null): AgentRun {
  return {
    schema_version: "1.0",
    agent_id: "iam-auditor",
    agent_version: "1.0.0",
    run_id: "01TEST",
    run_started_at: "2026-08-12T06:00:00Z",
    run_completed_at: "2026-08-12T06:01:00Z",
    run_status: "success",
    scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
    summary: {
      findings_count: 0,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      headline: "headline",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
    findings: [],
    checks,
  } as AgentRun;
}

function render(checks: CheckResult[] | null) {
  const view = buildAgentView({
    agent_id: "iam-auditor",
    region_runs: [makeRun(checks)],
    lambda: { exists: true, function_name: "x-iam-auditor" },
    schedules: [],
  });
  return {
    view,
    html: renderToStaticMarkup(
      createElement(AgentProfileCard, { view, canRunNow: false, accountId: null, canSuppress: false }),
    ),
  };
}

describe("AgentProfileCard unverified note", () => {
  it("notes an unverified check and leaves the status untouched", () => {
    const { view, html } = render([
      { name: "a", status: "error", findings_count: 0, error_kind: "AccessDenied" },
    ]);
    expect(view.status).toBe("healthy");
    expect(html).toContain(UNVERIFIED_NOTE);
  });

  it("carries no note when every check passed", () => {
    expect(render([{ name: "a", status: "pass", findings_count: 0 }]).html).not.toContain(
      UNVERIFIED_NOTE,
    );
  });

  it("carries no note for a run that predates checks", () => {
    expect(render(null).html).not.toContain(UNVERIFIED_NOTE);
  });
});
