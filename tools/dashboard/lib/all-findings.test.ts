// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  aggregateFindings,
  applyFilters,
  findingsByIds,
  summarize,
  latestCompletedAt,
  agentsPresent,
  regionsPresent,
  severitiesPresent,
  type AgentRef,
} from "./all-findings";
import type { AgentRun, Finding, Severity } from "./schema/findings";

function f(over: Partial<Finding> & { finding_id: string; severity: Severity }): Finding {
  return {
    finding_id: over.finding_id,
    severity: over.severity,
    title: over.title ?? "t",
    description: over.description ?? "d",
    resource: over.resource ?? { type: "aws:s3:bucket", ids: ["a"], region: null },
    evidence: over.evidence ?? {},
    recommendation: over.recommendation ?? {
      summary: "s",
      confidence: "high",
      action_type: "manual_review",
      estimated_impact_usd_monthly: null,
    },
    tags: over.tags ?? [],
    metadata: over.metadata ?? null,
  };
}

function run(over: {
  agent_id: string;
  aws_region?: string;
  run_completed_at?: string;
  findings?: Finding[];
  run_id?: string;
}): AgentRun {
  return {
    schema_version: "1.0",
    agent_id: over.agent_id,
    agent_version: "1.0.0",
    run_id: over.run_id ?? `${over.agent_id}-${over.aws_region ?? "us-east-1"}`,
    run_started_at: "2026-05-01T00:00:00Z",
    run_completed_at: over.run_completed_at ?? "2026-05-01T00:01:00Z",
    run_status: "success",
    run_error: null,
    scope: {
      aws_account_id: "111111111111",
      aws_region: over.aws_region ?? "us-east-1",
      environment: "prod",
    },
    summary: {
      findings_count: over.findings?.length ?? 0,
      severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      headline: "h",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
    findings: over.findings ?? [],
  };
}

describe("aggregateFindings", () => {
  it("attaches agent identity + region, drops the suppression notice, sorts by severity→agent→title", () => {
    const refs: AgentRef[] = [
      {
        agentId: "security-scanner",
        run: run({
          agent_id: "security-scanner",
          aws_region: "us-east-1",
          findings: [
            f({ finding_id: "s-hi", severity: "high", title: "B" }),
            f({ finding_id: "s-crit", severity: "critical", title: "Public bucket" }),
            f({ finding_id: "security-scanner-suppressions-active", severity: "info", title: "Suppressions: ..." }),
          ],
        }),
      },
      {
        agentId: "iam-auditor",
        run: run({
          agent_id: "iam-auditor",
          aws_region: "us-east-1",
          findings: [f({ finding_id: "i-crit", severity: "critical", title: "Root no MFA" })],
        }),
      },
    ];
    const agg = aggregateFindings(refs);
    expect(agg.find((x) => x.finding_id === "security-scanner-suppressions-active")).toBeUndefined();
    // Both criticals tie on severity, so the tiebreak is the agent DISPLAY NAME, not the id:
    // "Guardrail Auditor" < "IAM Auditor". This flipped when security-scanner was relabelled from
    // "Security Scanner", which is the intended behaviour of a name-ordered list and the reason
    // this asserts the order rather than just the membership.
    expect(agg.map((x) => x.finding_id)).toEqual(["s-crit", "i-crit", "s-hi"]);
    const crit = agg[0]!;
    expect(crit.agentId).toBe("security-scanner");
    expect(crit.agentName).toBe("Guardrail Auditor");
    expect(crit.pillarId).toBe("security");
    expect(crit.region).toBe("us-east-1");
  });

  it("region falls back to scope.aws_region when resource.region is null", () => {
    const refs: AgentRef[] = [
      {
        agentId: "cost-watchdog",
        run: run({
          agent_id: "cost-watchdog",
          aws_region: "us-west-2",
          findings: [
            f({ finding_id: "c1", severity: "low", resource: { type: "aws:ec2:nat", ids: ["n1"], region: null } }),
            f({ finding_id: "c2", severity: "low", resource: { type: "aws:ec2:nat", ids: ["n2"], region: "eu-west-1" } }),
          ],
        }),
      },
    ];
    const byId = Object.fromEntries(aggregateFindings(refs).map((x) => [x.finding_id, x.region]));
    expect(byId["c1"]).toBe("us-west-2");
    expect(byId["c2"]).toBe("eu-west-1");
  });

  it("returns [] for no runs", () => {
    expect(aggregateFindings([])).toEqual([]);
  });

  it("attaches the run id each finding came from", () => {
    const runA = run({
      agent_id: "cost-watchdog",
      run_id: "run-a",
      findings: [f({ finding_id: "f-1", severity: "high" })],
    });
    const runB = run({
      agent_id: "cost-watchdog",
      run_id: "run-b",
      findings: [f({ finding_id: "f-2", severity: "high" })],
    });
    const out = aggregateFindings([
      { agentId: "cost-watchdog", run: runA },
      { agentId: "cost-watchdog", run: runB },
    ]);
    expect(out.find((x) => x.finding_id === "f-1")!.runId).toBe("run-a");
    expect(out.find((x) => x.finding_id === "f-2")!.runId).toBe("run-b");
  });
});

describe("applyFilters", () => {
  const refs: AgentRef[] = [
    {
      agentId: "cost-watchdog",
      run: run({ agent_id: "cost-watchdog", aws_region: "us-east-1", findings: [f({ finding_id: "c-east", severity: "high" })] }),
    },
    {
      agentId: "cost-watchdog",
      run: run({ agent_id: "cost-watchdog", aws_region: "us-west-2", findings: [f({ finding_id: "c-west", severity: "high" })] }),
    },
    {
      agentId: "iam-auditor",
      run: run({
        agent_id: "iam-auditor",
        aws_region: "us-east-1",
        findings: [
          f({ finding_id: "i-east", severity: "high" }),
          f({ finding_id: "i-supp", severity: "medium", metadata: { suppressed: true } }),
          f({ finding_id: "i-partial", severity: "medium", metadata: { partially_suppressed: true } }),
        ],
      }),
    },
  ];
  const agg = aggregateFindings(refs);

  it("no agent/region filter + showSuppressed false → all non-suppressed pass through", () => {
    expect(
      applyFilters(agg, { showSuppressed: false }).map((x) => x.finding_id).sort(),
    ).toEqual(["c-east", "c-west", "i-east", "i-partial"]);
  });

  it("agent filter narrows to one agent", () => {
    expect(
      applyFilters(agg, { agent: "iam-auditor", showSuppressed: true }).map((x) => x.finding_id).sort(),
    ).toEqual(["i-east", "i-partial", "i-supp"]);
  });
  it("region filter narrows to one region", () => {
    expect(applyFilters(agg, { region: "us-west-2", showSuppressed: true }).map((x) => x.finding_id)).toEqual(["c-west"]);
  });
  it("agent + region combine", () => {
    expect(
      applyFilters(agg, { agent: "cost-watchdog", region: "us-east-1", showSuppressed: true }).map((x) => x.finding_id),
    ).toEqual(["c-east"]);
  });
  it("hides fully-suppressed by default, keeps partially-suppressed", () => {
    expect(
      applyFilters(agg, { agent: "iam-auditor", showSuppressed: false }).map((x) => x.finding_id).sort(),
    ).toEqual(["i-east", "i-partial"]);
  });
  it("showSuppressed reveals fully-suppressed", () => {
    expect(applyFilters(agg, { agent: "iam-auditor", showSuppressed: true }).map((x) => x.finding_id)).toContain("i-supp");
  });
  it("severity filter narrows to one severity", () => {
    expect(
      applyFilters(agg, { severity: "high", showSuppressed: true }).map((x) => x.finding_id).sort(),
    ).toEqual(["c-east", "c-west", "i-east"]);
  });
  it("no severity filter (undefined) is unaffected by severity", () => {
    expect(
      applyFilters(agg, { showSuppressed: true }).map((x) => x.finding_id).sort(),
    ).toEqual(["c-east", "c-west", "i-east", "i-partial", "i-supp"]);
  });
});

describe("summarize", () => {
  it("counts total, per-severity, distinct agents and regions", () => {
    const refs: AgentRef[] = [
      {
        agentId: "cost-watchdog",
        run: run({
          agent_id: "cost-watchdog",
          aws_region: "us-east-1",
          findings: [f({ finding_id: "c1", severity: "critical" }), f({ finding_id: "c2", severity: "high" })],
        }),
      },
      {
        agentId: "iam-auditor",
        run: run({ agent_id: "iam-auditor", aws_region: "us-west-2", findings: [f({ finding_id: "i1", severity: "critical" })] }),
      },
    ];
    const s = summarize(aggregateFindings(refs));
    expect(s.total).toBe(3);
    expect(s.severityCounts.critical).toBe(2);
    expect(s.severityCounts.high).toBe(1);
    expect(s.severityCounts.low).toBe(0);
    expect(s.agentCount).toBe(2);
    expect(s.regionCount).toBe(2);
  });
  it("empty list → zeroed summary", () => {
    expect(summarize([])).toEqual({
      total: 0,
      informational: 0,
      severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      agentCount: 0,
      regionCount: 0,
    });
  });
});

describe("latestCompletedAt / agentsPresent / regionsPresent", () => {
  const refs: AgentRef[] = [
    {
      agentId: "cost-watchdog",
      run: run({ agent_id: "cost-watchdog", aws_region: "us-west-2", run_completed_at: "2026-05-03T00:00:00Z", findings: [f({ finding_id: "c", severity: "low" })] }),
    },
    {
      agentId: "iam-auditor",
      run: run({ agent_id: "iam-auditor", aws_region: "us-east-1", run_completed_at: "2026-05-05T00:00:00Z", findings: [f({ finding_id: "i", severity: "low" })] }),
    },
  ];
  it("latestCompletedAt returns the max completion timestamp", () => {
    expect(latestCompletedAt(refs)).toBe("2026-05-05T00:00:00Z");
  });
  it("latestCompletedAt is null for no runs", () => {
    expect(latestCompletedAt([])).toBeNull();
  });
  it("agentsPresent returns distinct {id,name} sorted by name", () => {
    expect(agentsPresent(aggregateFindings(refs))).toEqual([
      { id: "cost-watchdog", name: "Cost Watchdog" },
      { id: "iam-auditor", name: "IAM Auditor" },
    ]);
  });
  it("regionsPresent returns distinct regions sorted", () => {
    expect(regionsPresent(aggregateFindings(refs))).toEqual(["us-east-1", "us-west-2"]);
  });
});

describe("severitiesPresent", () => {
  it("returns distinct severities ordered critical -> info", () => {
    const refs: AgentRef[] = [
      {
        agentId: "cost-watchdog",
        run: run({
          agent_id: "cost-watchdog",
          aws_region: "us-east-1",
          findings: [
            f({ finding_id: "m1", severity: "medium" }),
            f({ finding_id: "c1", severity: "critical" }),
            f({ finding_id: "h1", severity: "high" }),
          ],
        }),
      },
    ];
    expect(severitiesPresent(aggregateFindings(refs))).toEqual(["critical", "high", "medium"]);
  });
  it("empty list -> empty array", () => {
    expect(severitiesPresent([])).toEqual([]);
  });
});

describe("applyFilters focus=actionable", () => {
  const base = {
    finding_id: "f1",
    severity: "high" as const,
    title: "t",
    description: "d",
    resource: { type: "x", ids: [], region: "us-east-1" },
    evidence: {},
    recommendation: { summary: "s", confidence: "high" as const, action_type: "manual_review" as const },
    tags: [],
    agentId: "a",
    agentName: "A",
    pillarId: "security" as const,
    region: "us-east-1",
  };
  it("keeps manual_review and auto_remediable, drops informational", () => {
    const findings = [
      { ...base, finding_id: "keep-manual" },
      { ...base, finding_id: "keep-auto", recommendation: { ...base.recommendation, action_type: "auto_remediable" as const } },
      { ...base, finding_id: "drop-info", recommendation: { ...base.recommendation, action_type: "informational" as const } },
    ];
    const out = applyFilters(findings, { showSuppressed: false, focus: "actionable" });
    expect(out.map((f) => f.finding_id)).toEqual(["keep-manual", "keep-auto"]);
  });
  it("no focus keeps informational", () => {
    const findings = [{ ...base, recommendation: { ...base.recommendation, action_type: "informational" as const } }];
    expect(applyFilters(findings, { showSuppressed: false })).toHaveLength(1);
  });
});

describe("findingsByIds", () => {
  const findings = [
    { finding_id: "a", agentId: "x" },
    { finding_id: "b", agentId: "y" },
    { finding_id: "c", agentId: "z" },
  ];

  it("keeps only the named findings, in the source order", () => {
    expect(findingsByIds(findings, ["c", "a"]).map((f) => f.finding_id)).toEqual(["a", "c"]);
  });

  it("returns nothing for an empty scope, never the unscoped set", () => {
    // Mirrors findingsForPractice's rule for an unknown practice id. A scope that silently
    // widened to everything would leave the banner claiming a filter that is not applied.
    expect(findingsByIds(findings, [])).toEqual([]);
  });

  it("ignores ids that are not present rather than failing", () => {
    // A priority can outlive the run window: its findings age out while the week's brief does not.
    expect(findingsByIds(findings, ["a", "gone"]).map((f) => f.finding_id)).toEqual(["a"]);
  });
});
