// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { composeReport } from "./brief-compose";
import type { BriefInput } from "./brief-input";
import type { BriefNarrative } from "./brief-schema";
import { PILLARS } from "@/lib/pillars";

const input: BriefInput = {
  generatedAt: "2026-07-09T12:00:00Z", dateLine: "Week of July 6", windowDays: 7,
  dataVersion: "v1", weekStart: "2026-07-06", orgContext: null,
  posture: { status: "risk", totalCritical: 2, headline: "Action needed", allAgentsRan: true },
  stats: { criticals: 2, highs: 1, costUsd: 310, ranCount: 1, totalAgents: 2, actionableTotal: 3, runCostUsd: 0.19 },
  pillars: PILLARS.map((p) => ({
    pillarId: p.id, label: p.label,
    status: p.id === "security" ? ("risk" as const) : ("healthy" as const),
    crit: p.id === "security" ? 2 : 0, high: p.id === "security" ? 1 : 0,
    agentNames: p.id === "security" ? ["Threat Scanner"] : [],
  })),
  candidates: [
    { findingId: "f1", agentId: "threat-scanner", pillarId: "security", severity: "critical", title: "Outdated base image", recommendation: "patch", resources: ["ecr:web"], impactUsd: null, tags: [] },
    { findingId: "f2", agentId: "threat-scanner", pillarId: "security", severity: "high", title: "Outdated client library", recommendation: "upgrade", resources: ["lambda:reports"], impactUsd: null, tags: [] },
  ],
  pillarDetail: [],
};

const account = { label: "staging", accountId: "123" };

const narrative: BriefNarrative = {
  executiveVerdict: "Mostly steady, with one focus area.",
  executiveParagraphs: ["A focused patch pass clears most of it."],
  complianceClause: null,
  technicalParagraphs: ["Priorities below."],
  priorities: [{ title: "Patch the container images", rationale: "highest risk", findingIds: ["f1", "f2"] }],
  pillarNotes: {
    security: "One focus area.", cost: "Nothing pressing.", availability: "Backups are in place.",
    operations: "Currency is drifting.", performance: "Headroom is adequate.",
  },
};

describe("composeReport with a narrative", () => {
  it("renders severity, agent, and resources from candidates (not the model)", () => {
    const m = composeReport(input, narrative, account, "model-x");
    expect(m.degraded).toBe(false);
    expect(m.modelId).toBe("model-x");
    expect(m.priorities).toHaveLength(1);
    const p = m.priorities[0]!;
    expect(p.rank).toBe(1);
    expect(p.title).toBe("Patch the container images");
    expect(p.severity).toBe("critical"); // worst of f1(critical) + f2(high)
    expect(p.resources).toEqual(["ecr:web", "lambda:reports"]);
    expect(m.stats.criticals).toBe(2);
    expect(m.executive.verdict).toContain("steady");
  });

  it("skips priorities whose findingIds are unknown", () => {
    const bad = { ...narrative, priorities: [{ title: "ghost", rationale: "x", findingIds: ["nope"] }] };
    expect(composeReport(input, bad, account, "m").priorities).toHaveLength(0);
  });

  it("surfaces compliance clause when orgContext is set", () => {
    const withOrg = { ...input, orgContext: "HIPAA-regulated" };
    const clause = { ...narrative, complianceClause: "A regulated clause." };
    const m = composeReport(withOrg, clause, account, "m");
    expect(m.executive.complianceClause).toBe("A regulated clause.");
  });

  it("nulls compliance clause when orgContext is null even if narrative provides one", () => {
    const clause = { ...narrative, complianceClause: "should be dropped" };
    const m = composeReport(input, clause, account, "m");
    expect(m.executive.complianceClause).toBeNull();
  });

  it("carries per-pillar crit/high onto the composed pillars", () => {
    const m = composeReport(input, narrative, account, "model-x");
    const sec = m.pillars.find((p) => p.pillarId === "security")!;
    expect(sec.crit).toBe(2);
    expect(sec.high).toBe(1);
  });

  it("carries per-pillar crit/high in the fallback path too", () => {
    const m = composeReport(input, null, account, null);
    const sec = m.pillars.find((p) => p.pillarId === "security")!;
    expect(sec.crit).toBe(2);
    expect(sec.high).toBe(1);
  });

  it("carries a note onto every pillar", () => {
    const m = composeReport(input, narrative, account, "m");
    expect(m.pillars).toHaveLength(5);
    for (const p of m.pillars) {
      expect(p.note, `pillar ${p.pillarId} has no note`).not.toBe("");
    }
  });
});

describe("composeReport fallback (null narrative)", () => {
  it("builds a degraded, severity-ranked model with no LLM prose", () => {
    const m = composeReport(input, null, account, null);
    expect(m.degraded).toBe(true);
    expect(m.modelId).toBeNull();
    expect(m.priorities[0]!.severity).toBe("critical");
    expect(m.priorities[0]!.title).toBe("Outdated base image");
    expect(m.stats.criticals).toBe(2);
  });

  it("fallback ranking holds for scrambled input", () => {
    const critical = { findingId: "f-crit", agentId: "threat-scanner", pillarId: "security" as const, severity: "critical" as const, title: "Critical", recommendation: "fix", resources: ["r1"], impactUsd: null, tags: [] };
    const high = { findingId: "f-high", agentId: "threat-scanner", pillarId: "security" as const, severity: "high" as const, title: "High", recommendation: "fix", resources: ["r2"], impactUsd: null, tags: [] };
    const medium = { findingId: "f-med", agentId: "threat-scanner", pillarId: "security" as const, severity: "medium" as const, title: "Medium", recommendation: "fix", resources: ["r3"], impactUsd: null, tags: [] };
    const scrambled = { ...input, candidates: [high, critical, medium] };
    const m = composeReport(scrambled, null, account, null);
    expect(m.priorities[0]!.severity).toBe("critical");
  });
});

describe("composeReport impactUsd summation", () => {
  it("sums impactUsd across a narrative-grouped set of candidates", () => {
    const withImpacts: BriefInput = {
      ...input,
      candidates: [
        { ...input.candidates[0]!, impactUsd: 100 },
        { ...input.candidates[1]!, impactUsd: 200 },
      ],
    };
    const m = composeReport(withImpacts, narrative, account, "m");
    expect(m.priorities[0]!.impactUsd).toBe(300);
  });

  it("yields a null impactUsd when every candidate in the group has a null impact", () => {
    // input's f1/f2 both carry impactUsd: null.
    const m = composeReport(input, narrative, account, "m");
    expect(m.priorities[0]!.impactUsd).toBeNull();
  });
});

describe("composeReport partial findingId resolution", () => {
  it("drops an unresolved id from the group but keeps a row for the resolved one", () => {
    const partial = { ...narrative, priorities: [{ title: "Patch", rationale: "x", findingIds: ["f1", "ghost"] }] };
    const m = composeReport(input, partial, account, "m");
    expect(m.priorities).toHaveLength(1);
    expect(m.priorities[0]!.findingIds).toEqual(["f1"]);
    expect(m.priorities[0]!.severity).toBe("critical"); // f1's own severity
  });
});

describe("composeReport cross-agent grouping", () => {
  it("tags the row with the first candidate's agent/pillar and unions resources across agents", () => {
    const crossAgentInput: BriefInput = {
      ...input,
      candidates: [
        { findingId: "sec-1", agentId: "threat-scanner", pillarId: "security", severity: "high", title: "sec finding", recommendation: "x", resources: ["ecr:a"], impactUsd: null, tags: [] },
        { findingId: "cost-1", agentId: "cost-watchdog", pillarId: "cost", severity: "medium", title: "cost finding", recommendation: "y", resources: ["ec2:b"], impactUsd: null, tags: [] },
      ],
    };
    const grouped = { ...narrative, priorities: [{ title: "Cross-cutting", rationale: "z", findingIds: ["sec-1", "cost-1"] }] };
    const m = composeReport(crossAgentInput, grouped, account, "m");
    const row = m.priorities[0]!;
    expect(row.agentId).toBe("threat-scanner");
    expect(row.pillarId).toBe("security");
    expect(row.resources).toEqual(["ecr:a", "ec2:b"]);
  });
});

describe("determinism guard", () => {
  it("has no digits in any prose field", () => {
    const m = composeReport(input, narrative, account, "m");
    const prose = [m.executive.verdict, ...m.executive.paragraphs, m.executive.complianceClause ?? "",
      ...m.technical.paragraphs, ...m.priorities.flatMap((p) => [p.title, p.rationale])].join(" ");
    expect(prose).not.toMatch(/\d/);
  });
});
