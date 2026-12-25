// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildBrief, severityPhrase } from "./brief";
import { aggregateAgentRuns } from "./pillars";
import type { AgentView, PillarId } from "./pillars";
import type { AgentRun } from "./schema/findings";
import type { LambdaState } from "./aws/lambda";

const NOW = new Date("2026-07-09T12:00:00Z");

function makeRun(opts: {
  startedAt: string;
  headline?: string;
  sev?: Partial<AgentRun["summary"]["severity_counts"]>;
  status?: AgentRun["run_status"];
}): AgentRun {
  return {
    schema_version: "1.0",
    agent_id: "x",
    agent_version: "t",
    run_id: "r1",
    run_started_at: opts.startedAt,
    run_completed_at: opts.startedAt,
    run_status: opts.status ?? "success",
    scope: { aws_account_id: "000000000000", aws_region: "us-east-1", environment: "test" },
    summary: {
      findings_count: 1,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0, ...opts.sev },
      headline: opts.headline ?? "1 finding.",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 1 },
    findings: [],
  };
}

function makeView(opts: {
  name: string;
  pillarId?: PillarId | null;
  run?: AgentRun | null;
  status?: AgentView["status"];
}): AgentView {
  const runs = opts.run ? [opts.run] : [];
  return {
    agentId: opts.name.toLowerCase().replace(/ /g, "-"),
    displayName: opts.name,
    pillarId: opts.pillarId ?? "security",
    status: opts.status ?? (opts.run ? "healthy" : "none"),
    leadStat: { value: "1", label: "findings" },
    lastRun: opts.run ?? null,
    regionRuns: runs,
    aggregate: aggregateAgentRuns(runs),
    lambda: { exists: false } as LambdaState,
    schedules: [],
  };
}

describe("severityPhrase", () => {
  it("joins criticals and highs with pluralization", () => {
    expect(severityPhrase(1, 2)).toBe("1 new critical and 2 new highs");
    expect(severityPhrase(2, 0)).toBe("2 new criticals");
    expect(severityPhrase(0, 1)).toBe("1 new high");
    expect(severityPhrase(0, 0)).toBeNull();
  });
});

describe("buildBrief", () => {
  it("counts agents that ran inside the 7-day window", () => {
    const views = [
      makeView({ name: "A", run: makeRun({ startedAt: "2026-07-09T06:00:00Z" }) }),
      makeView({ name: "B", run: makeRun({ startedAt: "2026-07-06T06:00:00Z" }) }),
      makeView({ name: "C", run: null }),
    ];
    const b = buildBrief(views, NOW);
    expect(b.ranCount).toBe(2);
    expect(b.totalAgents).toBe(3);
    expect(b.isEmpty).toBe(false);
  });

  it("includes a run from 3 days ago and excludes a run from 8 days ago", () => {
    const views = [
      makeView({ name: "A", run: makeRun({ startedAt: "2026-07-06T12:00:00Z" }) }),
      makeView({ name: "B", run: makeRun({ startedAt: "2026-07-01T06:00:00Z" }) }),
    ];
    const b = buildBrief(views, NOW);
    expect(b.ranCount).toBe(1);
  });

  it("sums criticals/highs from in-window runs only", () => {
    const views = [
      makeView({ name: "A", run: makeRun({ startedAt: "2026-07-09T06:00:00Z", sev: { critical: 1, high: 2 } }) }),
      makeView({ name: "B", run: makeRun({ startedAt: "2026-07-01T06:00:00Z", sev: { critical: 5 } }) }),
    ];
    const b = buildBrief(views, NOW);
    expect(b.criticals).toBe(1);
    expect(b.highs).toBe(2);
  });

  it("calls out the agent with the most criticals, using the headline narrative detail", () => {
    const views = [
      makeView({ name: "Quiet", run: makeRun({ startedAt: "2026-07-09T06:00:00Z" }) }),
      makeView({
        name: "Threat Scanner",
        run: makeRun({
          startedAt: "2026-07-09T08:00:00Z",
          sev: { critical: 2 },
          headline: "2 critical findings — GuardDuty flagged an SSH brute-force.",
        }),
      }),
    ];
    const b = buildBrief(views, NOW);
    expect(b.callout).toEqual({
      agentName: "Threat Scanner",
      text: "GuardDuty flagged an SSH brute-force.",
    });
  });

  it("falls back to the mechanical lead when the headline has no narrative detail", () => {
    const views = [
      makeView({
        name: "IAM Auditor",
        run: makeRun({ startedAt: "2026-07-09T06:00:00Z", sev: { high: 1 }, headline: "1 high IAM risk." }),
      }),
    ];
    expect(buildBrief(views, NOW).callout).toEqual({ agentName: "IAM Auditor", text: "1 high IAM risk." });
  });

  it("breaks a criticals tie by most highs", () => {
    const views = [
      makeView({ name: "A", run: makeRun({ startedAt: "2026-07-09T06:00:00Z", sev: { critical: 1, high: 0 }, headline: "A lead." }) }),
      makeView({ name: "B", run: makeRun({ startedAt: "2026-07-09T07:00:00Z", sev: { critical: 1, high: 5 }, headline: "B lead." }) }),
    ];
    expect(buildBrief(views, NOW).callout).toEqual({ agentName: "B", text: "B lead." });
  });

  it("sums cost-pillar dollars from in-window runs, null when none", () => {
    const views = [
      makeView({ name: "Cost Watchdog", pillarId: "cost", run: makeRun({ startedAt: "2026-07-09T06:00:00Z", headline: "~$612/mo identified waste." }) }),
      makeView({ name: "Commitment Scanner", pillarId: "cost", run: makeRun({ startedAt: "2026-07-09T07:00:00Z", headline: "~$1,240/mo identified savings." }) }),
    ];
    expect(buildBrief(views, NOW).costUsd).toBe(1852);
    expect(buildBrief([makeView({ name: "A", run: makeRun({ startedAt: "2026-07-09T06:00:00Z" }) })], NOW).costUsd).toBeNull();
  });

  it("names failed agents that ran in the window", () => {
    const views = [
      makeView({ name: "Drift Watcher", status: "failed", run: makeRun({ startedAt: "2026-07-09T06:00:00Z", status: "failure" }) }),
    ];
    expect(buildBrief(views, NOW).failedAgents).toEqual(["Drift Watcher"]);
  });

  it("counts a slightly future-skewed run as recent", () => {
    const views = [
      makeView({ name: "A", run: makeRun({ startedAt: "2026-07-09T12:05:00Z" }) }),
    ];
    expect(buildBrief(views, NOW).ranCount).toBe(1);
  });

  it("is empty with lastActivity when nothing ran in the 7-day window", () => {
    const views = [
      makeView({ name: "A", run: makeRun({ startedAt: "2026-06-30T12:00:00Z" }) }),
      makeView({ name: "B", run: makeRun({ startedAt: "2026-07-01T12:00:00Z" }) }),
    ];
    const b = buildBrief(views, NOW);
    expect(b.isEmpty).toBe(true);
    expect(b.lastActivity).toEqual({ agentName: "B", relative: "8d ago" });
  });

  it("builds a week date line", () => {
    expect(buildBrief([], NOW).dateLine).toBe("Week of July 6");
  });

  it("aggregates counts and dollars across regions", () => {
    const useast = makeRun({ startedAt: "2026-07-09T06:00:00Z", headline: "~$100/mo identified waste.", sev: { critical: 1 } });
    const saeast: AgentRun = {
      ...makeRun({ startedAt: "2026-07-09T09:00:00Z", headline: "~$50/mo identified waste.", sev: { high: 2 } }),
      run_id: "r2",
      scope: { aws_account_id: "000000000000", aws_region: "sa-east-1", environment: "test" },
    };
    const runs = [useast, saeast];
    const v: AgentView = {
      ...makeView({ name: "Cost Watchdog", pillarId: "cost", run: useast }),
      regionRuns: runs,
      aggregate: aggregateAgentRuns(runs),
      lastRun: saeast,
    };
    const b = buildBrief([v], NOW);
    expect(b.criticals).toBe(1);
    expect(b.highs).toBe(2);
    expect(b.costUsd).toBe(150);
  });
});
