// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildStance } from "./stance";
import { aggregateAgentRuns } from "./pillars";
import type { AgentView, PillarId } from "./pillars";
import type { AgentRun, CheckResult } from "./schema/findings";
import type { LambdaState } from "./aws/lambda";

const NOW = new Date("2026-07-09T12:00:00Z");

function makeRun(opts: {
  startedAt: string;
  headline?: string;
  region?: string;
  environment?: string;
  checks?: CheckResult[];
}): AgentRun {
  return {
    schema_version: "1.0",
    agent_id: "x",
    agent_version: "t",
    run_id: "r1",
    run_started_at: opts.startedAt,
    run_completed_at: opts.startedAt,
    run_status: "success",
    scope: {
      aws_account_id: "000000000000",
      aws_region: opts.region ?? "us-east-1",
      environment: opts.environment ?? "prod",
    },
    summary: {
      findings_count: 1,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      headline: opts.headline ?? "1 finding.",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 1 },
    findings: [],
    ...(opts.checks ? { checks: opts.checks } : {}),
  };
}

function makeView(opts: { name: string; pillarId?: PillarId | null; run?: AgentRun | null }): AgentView {
  const runs = opts.run ? [opts.run] : [];
  return {
    agentId: opts.name.toLowerCase().replace(/ /g, "-"),
    displayName: opts.name,
    pillarId: opts.pillarId ?? "security",
    status: opts.run ? "healthy" : "none",
    leadStat: { value: "1", label: "findings" },
    lastRun: opts.run ?? null,
    regionRuns: runs,
    aggregate: aggregateAgentRuns(runs),
    lambda: { exists: false } as LambdaState,
    schedules: [],
  };
}

describe("buildStance", () => {
  it("counts agents and distinct scanned regions", () => {
    const views = [
      makeView({ name: "A", run: makeRun({ startedAt: "2026-07-09T06:00:00Z", region: "us-east-1" }) }),
      makeView({ name: "B", run: makeRun({ startedAt: "2026-07-09T07:00:00Z", region: "us-west-2" }) }),
      makeView({ name: "C", run: makeRun({ startedAt: "2026-07-09T08:00:00Z", region: "us-east-1" }) }),
    ];
    const s = buildStance(views, NOW);
    expect(s.regionCount).toBe(2);
    expect(s.agentCount).toBe(3);
  });

  it("derives last scan relative to now", () => {
    const views = [
      makeView({ name: "A", run: makeRun({ startedAt: "2026-07-09T06:00:00Z" }) }),
      makeView({ name: "B", run: makeRun({ startedAt: "2026-07-09T10:00:00Z" }) }),
    ];
    expect(buildStance(views, NOW).lastScanRelative).toBe("2h ago");
  });

  it("sums fleet run cost across agents' latest runs", () => {
    const withCost = (cost: number): AgentRun => ({
      ...makeRun({ startedAt: "2026-07-09T06:00:00Z" }),
      metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: cost, duration_seconds: 1 },
    });
    const a = withCost(0.05);
    const b = withCost(0.03);
    const views: AgentView[] = [
      { ...makeView({ name: "A" }), regionRuns: [a], aggregate: aggregateAgentRuns([a]), lastRun: a },
      { ...makeView({ name: "B" }), regionRuns: [b], aggregate: aggregateAgentRuns([b]), lastRun: b },
    ];
    expect(buildStance(views, NOW).runCostUsd).toBeCloseTo(0.08);
  });

  it("degrades gracefully with no runs", () => {
    const s = buildStance([makeView({ name: "A" })], NOW);
    expect(s.agentCount).toBe(1);
    expect(s.regionCount).toBe(0);
    expect(s.lastScanRelative).toBeNull();
  });

  it("counts every scanned region of one multi-region agent", () => {
    const runs = [
      makeRun({ startedAt: "2026-07-09T06:00:00Z", region: "us-east-1", headline: "$100/mo of waste." }),
      makeRun({ startedAt: "2026-07-09T09:00:00Z", region: "sa-east-1", headline: "$50/mo of waste." }),
    ];
    const v: AgentView = {
      ...makeView({ name: "Cost Watchdog", pillarId: "cost" }),
      regionRuns: runs,
      aggregate: aggregateAgentRuns(runs),
      lastRun: runs[1] ?? null,
    };
    expect(buildStance([v], NOW).regionCount).toBe(2);
  });
});
