// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { parseIdentifiedUsd, parseActionable } from "./pillars";
import { deriveAgentStatus, worstStatus, type AgentStatus } from "./pillars";
import { buildAgentView, agentDef, PILLARS } from "./pillars";
import { rollupPillars, overallPosture, pillarChips, filterByPillar } from "./pillars";
import { leadBeyondCount, splitHeadline } from "./pillars";
import {
  latestRunPerRegion,
  representativeRun,
  aggregateAgentRuns,
  fleetRunCostUsd,
} from "./pillars";
import type { AgentView, AgentViewFull } from "./pillars";
import type { AgentRun, SeverityCounts } from "./schema/findings";
import type { AgentSummary } from "./discover";
import type { LambdaState } from "./aws/lambda";
import { AGENT_PILLARS } from "./agents.generated";
import { DEMO_RUNS } from "@/test/fixtures/sample-runs";

describe("parseIdentifiedUsd", () => {
  it("extracts a $/mo figure", () => {
    expect(parseIdentifiedUsd("18 findings — ~$1,104/mo identified waste.")).toBe(1104);
  });
  it("returns null when absent", () => {
    expect(parseIdentifiedUsd("20 IAM findings — 17 actionable.")).toBeNull();
  });
  it("reads identified savings when it leads the headline", () => {
    expect(
      parseIdentifiedUsd(
        "Commitment posture: ~$4,200/mo identified savings across 3 opportunities; $180/mo underutilized",
      ),
    ).toBe(4200);
  });
  it("returns null for an underutilized-only headline", () => {
    expect(parseIdentifiedUsd("Commitment posture: $180/mo underutilized")).toBeNull();
  });
  it("returns null for an expiring-only headline", () => {
    expect(parseIdentifiedUsd("Commitment posture: $95/mo expiring within 30 days")).toBeNull();
  });
  it("returns null when there is no dollar figure at all", () => {
    expect(parseIdentifiedUsd("Commitment posture: 4 findings")).toBeNull();
  });
  it("still reads cost-watchdog's identified waste", () => {
    expect(parseIdentifiedUsd("18 findings, ~$1,104/mo identified waste.")).toBe(1104);
  });
});

describe("parseActionable", () => {
  it("extracts an actionable count", () => {
    expect(parseActionable("20 IAM findings (3 critical) — 17 actionable.")).toBe(17);
  });
  it("returns null when absent", () => {
    expect(parseActionable("18 findings — ~$1,104/mo identified waste.")).toBeNull();
  });
});

function makeRun(over: {
  status?: AgentRun["run_status"];
  sev?: Partial<SeverityCounts>;
} = {}): AgentRun {
  const sev: SeverityCounts = {
    critical: 0, high: 0, medium: 0, low: 0, info: 0, ...over.sev,
  };
  return {
    schema_version: "1.0",
    agent_id: "x",
    agent_version: "1.0.0",
    run_id: "01TEST",
    run_started_at: "2026-05-29T08:00:00Z",
    run_completed_at: "2026-05-29T08:01:00Z",
    run_status: over.status ?? "success",
    scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
    summary: {
      findings_count: sev.critical + sev.high + sev.medium + sev.low + sev.info,
      severity_counts: sev,
      headline: "headline",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
    findings: [],
  };
}

describe("fleetRunCostUsd", () => {
  const withCost = (cost: number): AgentRun => ({
    ...makeRun(),
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: cost, duration_seconds: 1 },
  });
  const v = (agentId: string, runs: AgentRun[]): AgentViewFull =>
    ({ agentId, regionRuns: runs }) as AgentViewFull;

  it("sums model_cost_usd across each agent's region runs; no-LLM agents add 0", () => {
    const views = [
      v("threat-scanner", [withCost(0.05), withCost(0.03)]),
      v("iam-auditor", [withCost(0.04)]),
      v("drift-watcher", [withCost(0)]),
    ];
    expect(fleetRunCostUsd(views)).toBeCloseTo(0.12);
  });

  it("is 0 when there are no runs", () => {
    expect(fleetRunCostUsd([v("x", [])])).toBe(0);
  });
});

describe("deriveAgentStatus", () => {
  it("null run -> none", () => expect(deriveAgentStatus(null)).toBe("none"));
  it("failed run -> failed", () =>
    expect(deriveAgentStatus(makeRun({ status: "failure" }))).toBe("failed"));
  it("any critical -> risk", () =>
    expect(deriveAgentStatus(makeRun({ sev: { critical: 1 } }))).toBe("risk"));
  it("high but no critical -> attention", () =>
    expect(deriveAgentStatus(makeRun({ sev: { high: 2 } }))).toBe("attention"));
  it("no critical/high -> healthy", () =>
    expect(deriveAgentStatus(makeRun({ sev: { low: 5 } }))).toBe("healthy"));
});

describe("worstStatus", () => {
  it("picks the highest-rank status", () => {
    expect(worstStatus(["healthy", "risk", "attention"])).toBe("risk");
  });
  it("ranks failed above attention but below risk", () => {
    expect(worstStatus(["attention", "failed"])).toBe("failed");
    expect(worstStatus(["failed", "risk"])).toBe("risk");
  });
  it("empty -> none", () => expect(worstStatus([])).toBe("none"));
});

function makeSummary(
  over: Partial<AgentSummary> & { agent_id: string; last_run?: AgentRun | null },
): AgentSummary {
  const lambda: LambdaState = { exists: true, function_name: `x-${over.agent_id}` };
  return {
    agent_id: over.agent_id,
    agent_version: "1.0.0",
    artifact_version: null,
    region_runs: over.region_runs ?? (over.last_run ? [over.last_run] : []),
    runs_read_failed: over.runs_read_failed ?? false,
    state_read_failed: over.state_read_failed ?? false,
    lambda: over.lambda ?? lambda,
    schedules: over.schedules ?? [],
  };
}

describe("agentDef", () => {
  it("gives the fallback name to an id that is also an Object.prototype key", () => {
    expect(agentDef("constructor")).toEqual({ displayName: "Constructor", pillarId: null });
  });
  it("maps known agents to friendly names + pillars", () => {
    expect(agentDef("iam-auditor")).toEqual({ displayName: "IAM Auditor", pillarId: "security" });
    expect(agentDef("cost-watchdog")).toEqual({ displayName: "Cost Watchdog", pillarId: "cost" });
  });
  it("maps drift-watcher to the operations pillar", () => {
    expect(agentDef("drift-watcher")).toEqual({
      displayName: "Drift Watcher",
      pillarId: "operations",
    });
  });
  it("maps reliability-scanner to the availability pillar", () => {
    expect(agentDef("reliability-scanner")).toEqual({
      displayName: "Reliability Scanner",
      pillarId: "availability",
    });
  });
  it("title-cases unknown agents with a null pillar", () => {
    expect(agentDef("new-thing")).toEqual({ displayName: "New Thing", pillarId: null });
  });
});

describe("PILLARS", () => {
  it("lists the five OpsyBots pillars in order", () => {
    expect(PILLARS.map((p) => p.id)).toEqual([
      "security", "cost", "availability", "operations", "performance",
    ]);
  });
});

describe("buildAgentView runsReadFailed", () => {
  it("carries a failed runs read onto the view", () => {
    const v = buildAgentView(makeSummary({ agent_id: "iam-auditor", runs_read_failed: true }));
    expect(v.runsReadFailed).toBe(true);
  });

  it("leaves it undefined when the input omits the field", () => {
    const { runs_read_failed: _omit, ...rest } = makeSummary({ agent_id: "iam-auditor" });
    expect(buildAgentView(rest).runsReadFailed).toBeUndefined();
  });
});

describe("buildAgentView stateReadFailed", () => {
  it("passes the loader's flag through", () => {
    expect(buildAgentView(makeSummary({ agent_id: "iam-auditor", state_read_failed: true })).stateReadFailed).toBe(true);
    expect(buildAgentView(makeSummary({ agent_id: "iam-auditor" })).stateReadFailed).toBe(false);
  });
});

describe("buildAgentView lead stat", () => {
  it("cost agent leads with $/mo from the headline", () => {
    const run = makeRun({ sev: { high: 4, medium: 5, low: 6, info: 3 } });
    run.summary.headline = "18 findings — ~$1,104/mo identified waste.";
    const v = buildAgentView(makeSummary({ agent_id: "cost-watchdog", last_run: run }));
    expect(v.displayName).toBe("Cost Watchdog");
    expect(v.pillarId).toBe("cost");
    expect(v.leadStat.value).toBe("$1,104/mo");
    expect(v.leadStat.label).toBe("15 findings");
  });
  it("security agent leads with its findings, the informational ones left out", () => {
    const run = makeRun({ sev: { critical: 3, high: 2, medium: 6, low: 6, info: 3 } });
    run.summary.headline = "20 IAM findings — 17 actionable.";
    const v = buildAgentView(makeSummary({ agent_id: "iam-auditor", last_run: run }));
    expect(v.status).toBe("risk");
    expect(v.leadStat.value).toBe("17");
    expect(v.leadStat.label).toBe("findings");
  });
  it("says one finding, not one findings", () => {
    const label = (agent_id: string, headline: string) => {
      const run = makeRun({ sev: { high: 1 } });
      run.summary.headline = headline;
      return buildAgentView(makeSummary({ agent_id, last_run: run })).leadStat.label;
    };
    expect(label("iam-auditor", "1 IAM findings (1 high)")).toBe("finding");
    expect(label("cost-watchdog", "1 findings in us-east-1 (1 high)")).toBe("finding");
    expect(label("cost-watchdog", "1 findings — ~$40/mo identified waste")).toBe("1 finding");
  });
  it("no run -> placeholder lead stat", () => {
    const v = buildAgentView(makeSummary({ agent_id: "iam-auditor", last_run: null }));
    expect(v.status).toBe("none");
    expect(v.leadStat).toEqual({ value: "—", label: "no runs yet" });
  });
});

function securityRun(critical: number) {
  const run = makeRun({ sev: { critical, high: 1, low: 2 } });
  run.summary.headline = `findings — ${critical} critical`;
  return run;
}

describe("rollupPillars", () => {
  it("groups agents by pillar, marks empty pillars coming-soon, and rolls up worst status", () => {
    const views = [
      buildAgentView(makeSummary({ agent_id: "iam-auditor", last_run: securityRun(3) })),
      buildAgentView(makeSummary({ agent_id: "security-scanner", last_run: securityRun(2) })),
    ];
    const pillars = rollupPillars(views);
    const security = pillars.find((p) => p.id === "security")!;
    expect(security.comingSoon).toBe(false);
    expect(security.status).toBe("risk");
    expect(security.agents).toHaveLength(2);
    expect(security.metric).toContain("5 critical");
    expect(security.metric).toContain("IAM Auditor");

    const availability = pillars.find((p) => p.id === "availability")!;
    expect(availability.comingSoon).toBe(true);
    expect(availability.status).toBe("none");
  });

  it("places drift-watcher in the operations pillar (no longer coming-soon)", () => {
    const run = makeRun({ sev: { info: 4 } });
    // Deliberately the pre-v0.34.0 headline wording ("removed", not "disappeared"). Stored runs
    // written before that release genuinely carry this string, and nothing here parses the
    // headline for either word, so this is a backward-compatibility case, not a stale fixture to
    // "fix" into the current wording.
    run.summary.headline = "3 resource(s) appeared, 1 removed in us-east-1";
    const pillars = rollupPillars([
      buildAgentView(makeSummary({ agent_id: "drift-watcher", last_run: run })),
    ]);
    const ops = pillars.find((p) => p.id === "operations")!;
    expect(ops.comingSoon).toBe(false);
    expect(ops.status).toBe("healthy");
    expect(ops.agents.map((a) => a.displayName)).toEqual(["Drift Watcher"]);
  });

  it("places reliability-scanner in the availability pillar (no longer coming-soon)", () => {
    const run = makeRun({ sev: { high: 1 } });
    run.summary.headline = "4 findings — 1 actionable";
    const pillars = rollupPillars([
      buildAgentView(makeSummary({ agent_id: "reliability-scanner", last_run: run })),
    ]);
    const availability = pillars.find((p) => p.id === "availability")!;
    expect(availability.comingSoon).toBe(false);
    expect(availability.status).toBe("attention");
    expect(availability.agents.map((a) => a.displayName)).toEqual(["Reliability Scanner"]);
  });

  it("cost pillar metric sums identified $/mo", () => {
    const run = makeRun({ sev: { high: 4 } });
    run.summary.headline = "18 findings — ~$1,104/mo identified waste.";
    const pillars = rollupPillars([
      buildAgentView(makeSummary({ agent_id: "cost-watchdog", last_run: run })),
    ]);
    expect(pillars.find((p) => p.id === "cost")!.metric).toContain("$1,104/mo");
  });

  it("says 'No runs' for a pillar with no agent runs, not why: the bucket shows only that none has run", () => {
    const pillars = rollupPillars([
      buildAgentView(makeSummary({ agent_id: "cost-watchdog", last_run: makeRun() })),
    ]);
    const availability = pillars.find((p) => p.id === "availability")!;
    expect(availability.comingSoon).toBe(true);
    expect(availability.metric).toBe("No runs");
    expect(availability.metric).not.toContain("planned");
  });
});

describe("overallPosture", () => {
  it("headlines total open criticals", () => {
    const views = [
      buildAgentView(makeSummary({ agent_id: "iam-auditor", last_run: securityRun(3) })),
      buildAgentView(makeSummary({ agent_id: "security-scanner", last_run: securityRun(2) })),
    ];
    const posture = overallPosture(rollupPillars(views));
    expect(posture.status).toBe("risk");
    expect(posture.totalCritical).toBe(5);
    expect(posture.headline).toBe("Action needed, 5 critical open");
  });

  it("reports all clear when healthy", () => {
    const run = makeRun({ sev: { low: 3 } });
    const posture = overallPosture(
      rollupPillars([buildAgentView(makeSummary({ agent_id: "iam-auditor", last_run: run }))]),
    );
    expect(posture.status).toBe("healthy");
    expect(posture.allAgentsRan).toBe(true);
    expect(posture.headline).toBe("All clear");
  });

  it("does not say All clear when a clean pillar sits beside an agent that has never run", () => {
    // worstStatus ranks healthy above none, so this fleet rolls up "healthy". The status is
    // deliberately left there (StatusDot and pillarChips share that ranking); it is the CLAIM
    // that has to be honest.
    const run = makeRun({ sev: { low: 3 } });
    const posture = overallPosture(
      rollupPillars([
        buildAgentView(makeSummary({ agent_id: "iam-auditor", last_run: run })),
        buildAgentView(makeSummary({ agent_id: "cost-watchdog" })),
      ]),
    );
    expect(posture.status).toBe("healthy");
    expect(posture.allAgentsRan).toBe(false);
    expect(posture.headline).toBe("Nothing critical, but not every agent has run");
  });

  it("says some checks could not run when every agent ran but a check was refused or crashed", () => {
    const run = {
      ...makeRun({ sev: { low: 3 } }),
      checks: [{ name: "c", status: "error" as const, findings_count: 0 }],
    };
    const posture = overallPosture(
      rollupPillars([buildAgentView(makeSummary({ agent_id: "iam-auditor", last_run: run }))]),
    );
    expect(posture.status).toBe("healthy");
    expect(posture.headline).toBe("Nothing critical, but some checks could not run");
  });

  it("lets the never-run branch win over the unverified one", () => {
    const run = {
      ...makeRun({ sev: { low: 3 } }),
      checks: [{ name: "c", status: "error" as const, findings_count: 0 }],
    };
    const posture = overallPosture(
      rollupPillars([
        buildAgentView(makeSummary({ agent_id: "iam-auditor", last_run: run })),
        buildAgentView(makeSummary({ agent_id: "cost-watchdog" })),
      ]),
    );
    expect(posture.headline).toBe("Nothing critical, but not every agent has run");
  });

  it("leaves a critical headline alone when agents are missing runs, because it is already true", () => {
    const posture = overallPosture(
      rollupPillars([
        buildAgentView(makeSummary({ agent_id: "iam-auditor", last_run: securityRun(2) })),
        buildAgentView(makeSummary({ agent_id: "cost-watchdog" })),
      ]),
    );
    expect(posture.allAgentsRan).toBe(false);
    expect(posture.headline).toBe("Action needed, 2 critical open");
  });
});

describe("leadBeyondCount", () => {
  // The leads are the agents' own, from each runner's headline.
  it.each([
    "20 IAM findings (4 high, 5 medium)",
    "18 findings in us-east-1 (4 high, 5 medium)",
    "1 performance findings in eu-west-1 (1 high)",
    "Commitment posture: 3 findings",
    "Quantum readiness: 4 post-quantum findings in us-east-1 (1 high, 3 low)",
  ])("is empty when the lead only counts findings: %s", (lead) => {
    expect(leadBeyondCount(lead)).toBe("");
  });

  it.each([
    [
      "Sunset posture: 5 end-of-support findings in us-east-1 (2 high, 3 low); 2 forced within 90 days, 1 already past due",
      "2 forced within 90 days, 1 already past due",
    ],
    [
      "Quantum readiness: 3 post-quantum findings in us-east-1 (3 high); 2 certificates before Chrome's P-256 cutoff",
      "2 certificates before Chrome's P-256 cutoff",
    ],
  ])("keeps what follows the count: %s", (lead, rest) => {
    expect(leadBeyondCount(lead)).toBe(rest);
  });

  it.each([
    "No IAM findings",
    "No resource changes in us-east-1",
    "3 resource(s) appeared, 1 disappeared in us-east-1",
    "Quantum readiness: 2 of 12 checks in us-east-1 could not be verified",
    "Commitment posture: ~$702/mo identified savings across 2 opportunities",
  ])("leaves a lead that is not a count of findings alone: %s", (lead) => {
    expect(leadBeyondCount(lead)).toBe(lead);
  });
});

describe("splitHeadline", () => {
  it("splits on the em dash into lead + detail (trimmed)", () => {
    expect(
      splitHeadline("18 findings in us-east-1 (4 high, 5 medium) — ~$1,104/mo identified. Tackle X."),
    ).toEqual({
      lead: "18 findings in us-east-1 (4 high, 5 medium)",
      detail: "~$1,104/mo identified. Tackle X.",
    });
  });
  it("returns the whole string as lead with empty detail when there is no em dash", () => {
    expect(splitHeadline("9 findings in us-east-1")).toEqual({
      lead: "9 findings in us-east-1",
      detail: "",
    });
  });
  it("splits only on the FIRST em dash (narrative may contain more)", () => {
    expect(splitHeadline("5 findings — do A — then B")).toEqual({
      lead: "5 findings",
      detail: "do A — then B",
    });
  });
});

describe("pillarChips", () => {
  it("maps active pillars to id/label/status and drops coming-soon", () => {
    const views = [
      buildAgentView(makeSummary({ agent_id: "iam-auditor", last_run: makeRun({ sev: { critical: 1 } }) })),
    ];
    const chips = pillarChips(rollupPillars(views));
    expect(chips).toEqual([{ id: "security", label: "Security", status: "risk" }]);
  });
});

describe("filterByPillar", () => {
  const views = [
    buildAgentView(makeSummary({ agent_id: "iam-auditor", last_run: makeRun({}) })),
    buildAgentView(makeSummary({ agent_id: "cost-watchdog", last_run: makeRun({}) })),
  ];
  it("filters to the pillar's agents", () => {
    expect(filterByPillar(views, "cost").map((v) => v.agentId)).toEqual(["cost-watchdog"]);
  });
  it("returns all for null or unknown pillar", () => {
    expect(filterByPillar(views, null)).toHaveLength(2);
    expect(filterByPillar(views, "nonsense")).toHaveLength(2);
  });
});

function runAt(over: {
  region?: string;
  startedAt?: string;
  headline?: string;
  sev?: Partial<SeverityCounts>;
  findings_count?: number;
  status?: AgentRun["run_status"];
}): AgentRun {
  const sev: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, ...over.sev };
  return {
    schema_version: "1.0",
    agent_id: "x",
    agent_version: "1.0.0",
    run_id: `r-${over.region ?? "us-east-1"}-${over.startedAt ?? "t"}`,
    run_started_at: over.startedAt ?? "2026-05-29T08:00:00Z",
    run_completed_at: "2026-05-29T08:01:00Z",
    run_status: over.status ?? "success",
    scope: { aws_account_id: "1", aws_region: over.region ?? "us-east-1", environment: "prod" },
    summary: {
      findings_count: over.findings_count ?? (sev.critical + sev.high + sev.medium + sev.low + sev.info),
      severity_counts: sev,
      headline: over.headline ?? "headline",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
    findings: [],
  };
}

describe("latestRunPerRegion", () => {
  it("keeps the newest run per region", () => {
    const runs = [
      runAt({ region: "us-east-1", startedAt: "2026-05-01T00:00:00Z" }),
      runAt({ region: "us-east-1", startedAt: "2026-05-03T00:00:00Z" }),
      runAt({ region: "sa-east-1", startedAt: "2026-05-02T00:00:00Z" }),
    ];
    const out = latestRunPerRegion(runs);
    expect(out).toHaveLength(2);
    const byRegion = Object.fromEntries(out.map((r) => [r.scope.aws_region, r.run_started_at]));
    expect(byRegion["us-east-1"]).toBe("2026-05-03T00:00:00Z");
    expect(byRegion["sa-east-1"]).toBe("2026-05-02T00:00:00Z");
  });
  it("empty in, empty out", () => expect(latestRunPerRegion([])).toEqual([]));
});

describe("representativeRun", () => {
  it("returns the max run_started_at", () => {
    const rep = representativeRun([
      runAt({ region: "us-east-1", startedAt: "2026-05-01T00:00:00Z" }),
      runAt({ region: "sa-east-1", startedAt: "2026-05-05T00:00:00Z" }),
    ]);
    expect(rep?.scope.aws_region).toBe("sa-east-1");
  });
  it("null on empty", () => expect(representativeRun([])).toBeNull());
});

describe("region-complete agent view", () => {
  it("lead stat and severity sum across regions", () => {
    const v = buildAgentView(makeSummary({
      agent_id: "security-scanner",
      region_runs: [
        runAt({ region: "us-east-1", sev: { critical: 1, high: 2 }, findings_count: 3 }),
        runAt({ region: "sa-east-1", sev: { high: 1 }, findings_count: 1 }),
      ],
    }));
    expect(v.leadStat.value).toBe("4"); // 3 + 1 findings
    expect(v.aggregate.severityCounts.critical).toBe(1);
    expect(v.status).toBe("risk");
  });
  it("cost pillar lead stat sums identified dollars across regions", () => {
    const v = buildAgentView(makeSummary({
      agent_id: "cost-watchdog",
      region_runs: [
        runAt({ region: "us-east-1", headline: "~$100/mo identified.", findings_count: 1 }),
        runAt({ region: "sa-east-1", headline: "~$50/mo identified.", findings_count: 1 }),
      ],
    }));
    expect(v.leadStat.value).toBe("$150/mo");
  });
});

describe("aggregateAgentRuns", () => {
  it("sums severities, findings, dollars and actionable across regions", () => {
    const agg = aggregateAgentRuns([
      runAt({ region: "us-east-1", startedAt: "2026-05-01T00:00:00Z", sev: { critical: 2, high: 1, info: 5 }, findings_count: 8, headline: "3 findings — ~$100/mo identified. 2 actionable." }),
      runAt({ region: "sa-east-1", startedAt: "2026-05-02T00:00:00Z", sev: { high: 1 }, findings_count: 1, headline: "1 finding — ~$50/mo identified. 1 actionable." }),
    ]);
    expect(agg.regions).toEqual(["sa-east-1", "us-east-1"]);
    expect(agg.severityCounts.critical).toBe(2);
    expect(agg.severityCounts.high).toBe(2);
    expect(agg.findingsCount).toBe(4);
    expect(agg.identifiedUsd).toBe(150);
    expect(agg.actionableCount).toBe(3);
    expect(agg.lastRunAt).toBe("2026-05-02T00:00:00Z");
    expect(agg.status).toBe("risk"); // a critical anywhere
  });
  it("null dollars/actionable when no region reports them", () => {
    const agg = aggregateAgentRuns([runAt({ headline: "20 IAM findings." })]);
    expect(agg.identifiedUsd).toBeNull();
    expect(agg.actionableCount).toBeNull();
  });
  it("worst status wins: a critical region beats a failed region", () => {
    const agg = aggregateAgentRuns([
      runAt({ region: "us-east-1", sev: { critical: 1 } }),
      runAt({ region: "sa-east-1", status: "failure" }),
    ]);
    expect(agg.status).toBe("risk");
  });
  it("empty runs -> none, zeros, null time", () => {
    const agg = aggregateAgentRuns([]);
    expect(agg.status).toBe("none");
    expect(agg.findingsCount).toBe(0);
    expect(agg.lastRunAt).toBeNull();
    expect(agg.regions).toEqual([]);
  });
});

// The fixtures must parse as a real agent's headline does: parseIdentifiedUsd anchors to the word
// "identified", and a headline without it silently blanks the cost pillar.
describe("demo fixture headlines", () => {
  const costAgents = Object.entries(AGENT_PILLARS)
    .filter(([, def]) => def.pillarId === "cost")
    .map(([id]) => id);

  it("covers both cost-pillar agents", () => {
    expect(costAgents.sort()).toEqual(["commitment-scanner", "cost-watchdog"]);
  });

  for (const agentId of ["cost-watchdog", "commitment-scanner"]) {
    it(`${agentId}'s demo headline parses to a dollar figure`, () => {
      const runs = DEMO_RUNS.filter((r) => r.agent_id === agentId);
      expect(runs.length).toBeGreaterThan(0);
      for (const run of runs) {
        expect(parseIdentifiedUsd(run.summary.headline)).toBeGreaterThan(0);
      }
    });
  }
});
