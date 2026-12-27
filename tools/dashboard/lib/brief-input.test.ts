// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { BRIEF_SCHEMA_VERSION, buildBriefCore, buildBriefInput, dataVersionOf, orgContextOf } from "./brief-input";
import { aggregateAgentRuns } from "./pillars";
import type { AgentView, AgentViewFull } from "./pillars";
import { RunHeader, type AgentRun } from "./schema/findings";
import { weekStartOf } from "./week";

function run(over: Partial<AgentRun> & { agent_id: string }): AgentRun {
  return {
    schema_version: "1.0",
    agent_id: over.agent_id,
    agent_version: "1",
    run_id: over.run_id ?? `${over.agent_id}-r1`,
    run_started_at: over.run_started_at ?? "2026-07-09T06:00:00Z",
    run_completed_at: "2026-07-09T06:01:00Z",
    run_status: over.run_status ?? "success",
    run_error: null,
    scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
    summary: over.summary ?? { findings_count: 1, severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, headline: "ok" },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
    findings: over.findings ?? [],
  };
}

function view(over: Partial<AgentViewFull> & { agentId: string }): AgentViewFull {
  const runs = over.regionRuns ?? (over.lastRun ? [over.lastRun] : []);
  return {
    agentId: over.agentId,
    displayName: over.displayName ?? over.agentId,
    pillarId: over.pillarId ?? "security",
    status: over.status ?? "healthy",
    leadStat: over.leadStat ?? { value: "0", label: "findings" },
    lastRun: over.lastRun ?? runs[runs.length - 1] ?? null,
    regionRuns: runs,
    aggregate: over.aggregate ?? aggregateAgentRuns(runs),
    lambda: over.lambda ?? { exists: true, function_name: `x-${over.agentId}` },
    schedules: [],
  } as AgentViewFull;
}

const NOW = new Date("2026-07-09T12:00:00Z");

describe("buildBriefInput", () => {
  it("sums criticals and highs from runs that started within the week window", () => {
    const views = [
      view({ agentId: "threat-scanner", pillarId: "security", lastRun: run({
        agent_id: "threat-scanner",
        summary: { findings_count: 3, severity_counts: { critical: 2, high: 1, medium: 0, low: 0, info: 0 }, headline: "3 actionable" },
      }) }),
    ];
    const input = buildBriefInput(views, NOW);
    expect(input.stats.criticals).toBe(2);
    expect(input.stats.highs).toBe(1);
    expect(input.stats.ranCount).toBe(1);
    expect(input.stats.totalAgents).toBe(1);
    expect(input.dateLine).toBe("Week of July 6");
    expect(input.weekStart).toBe(weekStartOf(NOW));
    expect(input.windowDays).toBe(7);
  });

  it("counts a run from 3 days ago within the 7-day window (would be excluded by a 24h window)", () => {
    const threeDaysAgo = view({ agentId: "iam-auditor", lastRun: run({
      agent_id: "iam-auditor",
      run_started_at: "2026-07-06T12:00:00Z",
      summary: { findings_count: 1, severity_counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 }, headline: "1 critical" },
    }) });
    const input = buildBriefInput([threeDaysAgo], NOW);
    expect(input.stats.ranCount).toBe(1);
    expect(input.stats.criticals).toBe(1);
  });

  it("sums cost-pillar identified dollars from headlines", () => {
    const views = [
      view({ agentId: "cost-watchdog", pillarId: "cost", lastRun: run({
        agent_id: "cost-watchdog",
        summary: { findings_count: 1, severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, headline: "~$310/mo identified waste" },
      }) }),
    ];
    expect(buildBriefInput(views, NOW).stats.costUsd).toBe(310);
  });

  it("sums fleet run cost from each agent's latest run metrics into stats", () => {
    const withCost = (agentId: string, cost: number): AgentRun => ({
      ...run({ agent_id: agentId }),
      metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: cost, duration_seconds: 1 },
    });
    const views = [
      view({ agentId: "threat-scanner", regionRuns: [withCost("threat-scanner", 0.05)] }),
      view({ agentId: "iam-auditor", regionRuns: [withCost("iam-auditor", 0.03)] }),
    ];
    expect(buildBriefInput(views, NOW).stats.runCostUsd).toBeCloseTo(0.08);
  });

  it("ignores runs older than 7 days for ranCount but keeps them for candidates", () => {
    const stale = view({ agentId: "iam-auditor", lastRun: run({ agent_id: "iam-auditor", run_started_at: "2026-07-01T00:00:00Z",
      findings: [{ finding_id: "f1", severity: "critical", title: "root keys", description: "", resource: { type: "iam", ids: ["root"] }, evidence: {}, recommendation: { summary: "rotate", confidence: "high", action_type: "manual_review" }, tags: [] }] }) });
    const input = buildBriefInput([stale], NOW);
    expect(input.stats.ranCount).toBe(0);
    expect(input.candidates).toHaveLength(1);
    expect(input.candidates[0]!.findingId).toBe("f1");
  });

  it("orders candidates by severity (critical before high)", () => {
    const v = view({ agentId: "security-scanner", lastRun: run({ agent_id: "security-scanner", findings: [
      { finding_id: "hi", severity: "high", title: "h", description: "", resource: { type: "s3", ids: ["b"] }, evidence: {}, recommendation: { summary: "x", confidence: "high", action_type: "manual_review" }, tags: [] },
      { finding_id: "cr", severity: "critical", title: "c", description: "", resource: { type: "ec2", ids: ["i"] }, evidence: {}, recommendation: { summary: "y", confidence: "high", action_type: "manual_review" }, tags: [] },
    ] }) });
    expect(buildBriefInput([v], NOW).candidates.map((c) => c.findingId)).toEqual(["cr", "hi"]);
  });

  describe("orders by the size of the monthly amount within a severity", () => {
    type Finding = AgentRun["findings"][number];
    const priced = (finding_id: string, severity: Finding["severity"], usd?: number | null): Finding => ({
      finding_id, severity, title: finding_id, description: "", resource: { type: "ec2", ids: ["i"] }, evidence: {},
      recommendation: { summary: "x", estimated_impact_usd_monthly: usd, confidence: "high", action_type: "manual_review" }, tags: [],
    });
    const inputOf = (findings: Finding[]) =>
      buildBriefInput([view({ agentId: "cost-watchdog", pillarId: "cost", lastRun: run({ agent_id: "cost-watchdog", findings }) })], NOW);
    const ids = (cs: { findingId: string }[]) => cs.map((c) => c.findingId);

    // cost-watchdog stores a saving as a negative amount; commitment-scanner stores positive ones.
    it("puts the largest amount first whatever its sign", () => {
      const input = inputOf([priced("save-50", "medium", -50), priced("cost-200", "medium", 200), priced("save-900", "medium", -900)]);
      expect(ids(input.candidates)).toEqual(["save-900", "cost-200", "save-50"]);
    });

    // Zero is how cost-watchdog writes "no price for this", and every agent without a dollar model
    // writes null. The two tie and keep their incoming order, so an unpriced cost finding gets no
    // head start over another pillar's finding at the cut.
    it("puts findings with no amount last, and counts zero as no amount", () => {
      const input = inputOf([priced("null", "medium", null), priced("zero", "medium", 0), priced("absent", "medium"), priced("save-5", "medium", -5)]);
      expect(ids(input.candidates)).toEqual(["save-5", "null", "zero", "absent"]);
    });

    it("keeps severity ahead of the amount", () => {
      const input = inputOf([priced("low-9000", "low", -9000), priced("high-none", "high"), priced("medium-10", "medium", -10)]);
      expect(ids(input.candidates)).toEqual(["high-none", "medium-10", "low-9000"]);
    });

    // The biggest saving is emitted LAST, behind more unpriced findings than either list holds, so
    // only the sort can bring it inside the cut.
    const crowded = () =>
      inputOf([...Array.from({ length: 40 }, (_, i) => priced(`none-${i}`, "medium")), priced("save-100", "medium", -100), priced("save-4000", "medium", -4000)]);

    it("keeps the biggest saving when the candidate list is cut", () => {
      const { candidates } = crowded();
      expect(candidates).toHaveLength(25);
      expect(ids(candidates).slice(0, 2)).toEqual(["save-4000", "save-100"]);
    });

    it("keeps the biggest saving when a pillar's detail is cut", () => {
      const [cost] = crowded().pillarDetail;
      expect(cost!.findings).toHaveLength(6);
      expect(ids(cost!.findings).slice(0, 2)).toEqual(["save-4000", "save-100"]);
    });
  });

  it("aggregates a pillar's crit/high counts from its agents' runs", () => {
    const v = view({ agentId: "threat-scanner", pillarId: "security", lastRun: run({
      agent_id: "threat-scanner",
      summary: { findings_count: 3, severity_counts: { critical: 2, high: 1, medium: 0, low: 0, info: 0 }, headline: "3 actionable" },
    }) });
    const input = buildBriefInput([v], NOW);
    const security = input.pillars.find((p) => p.pillarId === "security");
    expect(security).toBeDefined();
    expect(security!.crit).toBe(2);
    expect(security!.high).toBe(1);
  });

  it("counts what a pillar holds below high from the run summary, so an unread finding body still counts", () => {
    const v = view({ agentId: "cost-watchdog", pillarId: "cost", lastRun: run({
      agent_id: "cost-watchdog", findings: [],
      summary: { findings_count: 6, severity_counts: { critical: 0, high: 0, medium: 2, low: 1, info: 3 }, headline: "6" },
    }) });
    expect(buildBriefInput([v], NOW).pillars.find((p) => p.pillarId === "cost")!.lesser).toBe(3);
  });

  describe("says whether everything in a pillar was checked", () => {
    const ran = view({ agentId: "security-scanner", lastRun: run({ agent_id: "security-scanner" }) });
    const checkedWith = (other: AgentViewFull) =>
      buildBriefInput([ran, other], NOW).pillars.find((p) => p.pillarId === "security")!;

    it("is true when every agent ran this week and every check could look", () => {
      expect(checkedWith(view({ agentId: "iam-auditor", lastRun: run({ agent_id: "iam-auditor" }) })).fullyChecked).toBe(true);
    });

    it.each([
      ["an agent has never run", view({ agentId: "iam-auditor" })],
      ["an agent last ran before the report's week", view({ agentId: "iam-auditor", lastRun: run({ agent_id: "iam-auditor", run_started_at: "2026-06-01T00:00:00Z" }) })],
      ["AWS refused a check its read", view({ agentId: "iam-auditor", lastRun: { ...run({ agent_id: "iam-auditor" }), checks: [{ name: "password_policy", status: "error", findings_count: 0 }] } as AgentRun })],
    ])("is false when %s, though the pillar still reads healthy", (_why, other) => {
      expect(checkedWith(other)).toMatchObject({ status: "healthy", fullyChecked: false });
    });
  });

  it("actionableTotal mixes a parsed headline count with a fallback crit+high count", () => {
    const parsed = view({ agentId: "threat-scanner", pillarId: "security", lastRun: run({
      agent_id: "threat-scanner",
      summary: { findings_count: 5, severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, headline: "5 actionable" },
    }) });
    const fallback = view({ agentId: "iam-auditor", pillarId: "security", lastRun: run({
      agent_id: "iam-auditor",
      summary: { findings_count: 3, severity_counts: { critical: 2, high: 1, medium: 0, low: 0, info: 0 }, headline: "no counts here" },
    }) });
    const input = buildBriefInput([parsed, fallback], NOW);
    expect(input.stats.actionableTotal).toBe(8); // 5 (parsed) + (2 + 1) (fallback)
  });

  it("sums cost-pillar identified dollars across multiple agents that ran within the window", () => {
    const a = view({ agentId: "cost-watchdog", pillarId: "cost", lastRun: run({
      agent_id: "cost-watchdog",
      run_started_at: "2026-07-09T06:00:00Z",
      summary: { findings_count: 1, severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, headline: "~$100/mo identified waste" },
    }) });
    const b = view({ agentId: "commitment-scanner", pillarId: "cost", lastRun: run({
      agent_id: "commitment-scanner",
      run_started_at: "2026-07-09T07:00:00Z",
      summary: { findings_count: 1, severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, headline: "~$200/mo identified savings" },
    }) });
    expect(buildBriefInput([a, b], NOW).stats.costUsd).toBe(300);
  });

  it("orders pillarDetail by the PILLARS registry, not candidate-surface order", () => {
    // Cost findings appear before security findings in candidate order (cost view is listed
    // first), but the registry order is security, cost, availability, operations, performance.
    const costView = view({ agentId: "cost-watchdog", pillarId: "cost", lastRun: run({
      agent_id: "cost-watchdog", findings: [
        { finding_id: "cost-1", severity: "high", title: "idle instance", description: "", resource: { type: "ec2", ids: ["i"] }, evidence: {}, recommendation: { summary: "x", confidence: "high", action_type: "manual_review" }, tags: [] },
      ] }) });
    const securityView = view({ agentId: "iam-auditor", pillarId: "security", lastRun: run({
      agent_id: "iam-auditor", findings: [
        { finding_id: "sec-1", severity: "high", title: "root keys", description: "", resource: { type: "iam", ids: ["root"] }, evidence: {}, recommendation: { summary: "y", confidence: "high", action_type: "manual_review" }, tags: [] },
      ] }) });
    const input = buildBriefInput([costView, securityView], NOW);
    expect(input.pillarDetail.map((pd) => pd.pillarId)).toEqual(["security", "cost"]);
  });

  it("unions candidates and stats across regions", () => {
    const usEast = run({ agent_id: "security-scanner", run_id: "se-use1", summary: { findings_count: 1, severity_counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 }, headline: "1" }, findings: [
      { finding_id: "f-use1", severity: "critical", title: "east", description: "", resource: { type: "s3:bucket", ids: ["b1"], region: "us-east-1" }, evidence: { query: "", raw: null, s3_ref: null }, recommendation: { summary: "fix", estimated_impact_usd_monthly: null, confidence: "high", action_type: "manual_review" }, tags: [] },
    ] });
    const saEast = { ...run({ agent_id: "security-scanner", run_id: "se-sae1", summary: { findings_count: 1, severity_counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 }, headline: "1" }, findings: [
      { finding_id: "f-sae1", severity: "high", title: "south", description: "", resource: { type: "s3:bucket", ids: ["b2"], region: "sa-east-1" }, evidence: { query: "", raw: null, s3_ref: null }, recommendation: { summary: "fix", estimated_impact_usd_monthly: null, confidence: "high", action_type: "manual_review" }, tags: [] },
    ] }), scope: { aws_account_id: "1", aws_region: "sa-east-1", environment: "prod" } };
    const v = view({ agentId: "security-scanner", pillarId: "security", regionRuns: [usEast, saEast] });
    const input = buildBriefInput([v], NOW);
    expect(input.stats.criticals).toBe(1);
    expect(input.stats.highs).toBe(1);
    expect(input.candidates.map((c) => c.findingId).sort()).toEqual(["f-sae1", "f-use1"]);
  });
});

/** The same view at the header parse tier: every run re-parsed with findings[] omitted. */
function stripFindings(v: AgentViewFull): AgentView {
  const regionRuns = v.regionRuns.map((r) => RunHeader.parse(r));
  return { ...v, regionRuns, lastRun: v.lastRun ? RunHeader.parse(v.lastRun) : null };
}

describe("buildBriefCore", () => {
  const withFindings = (agentId: string, runId: string, region: string, findingId: string): AgentRun => ({
    ...run({
      agent_id: agentId,
      run_id: runId,
      summary: { findings_count: 1, severity_counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 }, headline: "~$120/mo identified waste · 1 actionable" },
      findings: [
        { finding_id: findingId, severity: "critical", title: "t", description: "", resource: { type: "ec2", ids: ["i"] }, evidence: {}, recommendation: { summary: "fix", confidence: "high", action_type: "manual_review" }, tags: [] },
      ],
    }),
    scope: { aws_account_id: "1", aws_region: region, environment: "prod" },
  });

  const fullViews = (): AgentViewFull[] => [
    view({
      agentId: "cost-watchdog",
      pillarId: "cost",
      regionRuns: [
        withFindings("cost-watchdog", "cw-use1", "us-east-1", "f-use1"),
        withFindings("cost-watchdog", "cw-usw2", "us-west-2", "f-usw2"),
      ],
    }),
    view({ agentId: "iam-auditor", pillarId: "security", regionRuns: [withFindings("iam-auditor", "ia-use1", "us-east-1", "f-ia")] }),
  ];

  it("yields the same dataVersion at the header tier as the full tier for the same runs", () => {
    const full = fullViews();
    expect(buildBriefCore(full.map(stripFindings), NOW).dataVersion).toBe(
      buildBriefInput(full, NOW).dataVersion,
    );
  });

  it("yields every other core field identically at the header tier", () => {
    const full = fullViews();
    const { candidates: _c, pillarDetail: _p, ...fullCore } = buildBriefInput(full, NOW);
    expect(buildBriefCore(full.map(stripFindings), NOW)).toEqual(fullCore);
  });

  it("the header tier really has no finding bodies to read", () => {
    const [headerView] = fullViews().map(stripFindings);
    expect(headerView!.regionRuns[0]).not.toHaveProperty("findings");
  });
});

describe("dataVersionOf", () => {
  it("is stable regardless of view order and changes when a run id changes", () => {
    const a = view({ agentId: "a", lastRun: run({ agent_id: "a", run_id: "a1" }) });
    const b = view({ agentId: "b", lastRun: run({ agent_id: "b", run_id: "b1" }) });
    const v1 = dataVersionOf([a, b]);
    const v2 = dataVersionOf([b, a]);
    expect(v1).toBe(v2);
    const b2 = view({ agentId: "b", lastRun: run({ agent_id: "b", run_id: "b2" }) });
    expect(dataVersionOf([a, b2])).not.toBe(v1);
  });

  it("dataVersion reflects every region run", () => {
    // b adds a NON-representative region (r0) while keeping r1 last, so an old
    // lastRun-only hash would be identical for a and b; the all-runs hash differs.
    const a = view({ agentId: "x", regionRuns: [run({ agent_id: "x", run_id: "r1" })] });
    const b = view({
      agentId: "x",
      regionRuns: [run({ agent_id: "x", run_id: "r0" }), run({ agent_id: "x", run_id: "r1" })],
    });
    expect(dataVersionOf([a])).not.toBe(dataVersionOf([b]));
  });

  it("changes when the schema version changes, stable for a fixed version", () => {
    const a = view({ agentId: "a", lastRun: run({ agent_id: "a", run_id: "a1" }) });
    expect(dataVersionOf([a], "1")).not.toBe(dataVersionOf([a], "2"));
    expect(dataVersionOf([a], "1")).toBe(dataVersionOf([a], "1"));
  });

  it("pins the brief schema version, so a contract change invalidates cached briefs", () => {
    expect(BRIEF_SCHEMA_VERSION).toBe("7");
  });
});

describe("orgContextOf", () => {
  it("returns the first non-null lambda org context, else null", () => {
    expect(orgContextOf([view({ agentId: "a" })])).toBeNull();
    const reg = view({ agentId: "b" });
    (reg.lambda as { org_context?: string }).org_context = "HIPAA-regulated";
    expect(orgContextOf([reg])).toBe("HIPAA-regulated");
  });

  it("reads the template's own default as nothing said, and keeps looking", () => {
    // Every install that leaves the field alone carries this text. Handed to the brief as if someone
    // had written it, it let the model add a compliance sentence nobody asked for.
    const withContext = (agentId: string, org_context: string) => {
      const v = view({ agentId });
      (v.lambda as { org_context?: string }).org_context = org_context;
      return v;
    };
    const stock = withContext("a", "an organization running on AWS");
    expect(orgContextOf([stock])).toBeNull();
    expect(orgContextOf([withContext("a", "  ")])).toBeNull();
    expect(orgContextOf([stock, withContext("b", "a HIPAA-regulated clinic")])).toBe("a HIPAA-regulated clinic");
  });
});

describe("buildBriefCore practice coverage", () => {
  it("carries practice counts, from the header tier", () => {
    // rollupPractices reads checks[], which lives on RunHeader, so this costs no extra read and
    // no full-tier parse. Same source the Overview's ring reads, before its live overlay.
    // `run()` builds its fields explicitly and does not carry `checks` through, so attach it
    // here rather than passing it in and silently getting a run with no check block.
    const r: AgentRun = {
      ...run({ agent_id: "security-scanner" }),
      checks: [{ name: "cloudtrail_posture", status: "pass", findings_count: 0 }],
    };
    const core = buildBriefCore([stripFindings(view({ agentId: "security-scanner", lastRun: r }))], NOW);
    expect(core.practices).toBeDefined();
    expect(core.practices!.inPlace).toBeGreaterThan(0);
  });

  it("leaves BRIEF_SCHEMA_VERSION alone, because nothing stale can be served", () => {
    // Same reasoning degradedAttempts records: the bump rule exists so a cached snapshot cannot
    // serve stale CONTENT, and no content moved. `practices` is additive and absent reads as
    // unknown, so an older report renders no coverage line rather than a wrong one. Bumping would
    // cost one Bedrock regeneration per account-week to make one line appear a few days earlier.
    // "5" was the posture headline (#903), "6" the order of the findings and "7" the order of the
    // priorities with what the prose may claim, never practices.
    expect(BRIEF_SCHEMA_VERSION).toBe("7");
  });
});
