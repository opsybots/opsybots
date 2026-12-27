// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ReportView } from "./report-view";
import type { PriorityRow, ReportModel } from "@/lib/brief-compose";

const model: ReportModel = {
  generatedAt: "2026-07-30T12:00:00Z", dateLine: "Week of July 27", windowDays: 7,
  dataVersion: "v1", modelId: "m", degraded: false,
  account: { label: "staging", accountId: "123" },
  posture: { status: "risk", totalCritical: 2, headline: "Action needed", allAgentsRan: true },
  stats: { criticals: 2, highs: 1, costUsd: null, ranCount: 1, totalAgents: 2, actionableTotal: 3, runCostUsd: 0.19 },
  executive: { verdict: "Steady.", paragraphs: ["All fine."], complianceClause: null },
  technical: { paragraphs: [] },
  priorities: [],
  pillars: [
    { pillarId: "security", label: "Security", status: "risk", note: "One focus area.", crit: 2, high: 1 },
    { pillarId: "cost", label: "Cost", status: "healthy", note: "", crit: 0, high: 0, lesser: 0, fullyChecked: true },
    { pillarId: "operations", label: "Operations", status: "attention", note: "", crit: 0, high: 3 },
  ],
  pillarDetail: [],
};

function priority(over: Partial<PriorityRow> = {}): PriorityRow {
  return {
    rank: 1,
    title: "Rotate the key",
    rationale: "Standing credential risk.",
    severity: "critical",
    pillarId: "security",
    agentId: "iam-auditor",
    findingIds: ["a", "b"],
    resources: [],
    impactUsd: null,
    ...over,
  };
}

const render = (m: ReportModel, accountName = "staging") =>
  renderToStaticMarkup(ReportView({ model: m, accountName }));

describe("ReportView posture by pillar", () => {
  it("renders the model note when there is one", () => {
    expect(render(model)).toContain("One focus area.");
  });

  it("falls back to the counts when a note is missing, so no card is blank", () => {
    const html = render(model);
    expect(html).toContain("Nothing outstanding");
    expect(html).toContain("3 high");
  });

  it("says nothing is outstanding only when nothing was found and everything was checked", () => {
    const cost = (over: Partial<ReportModel["pillars"][number]>) =>
      render({ ...model, pillars: [{ pillarId: "cost", label: "Cost", status: "healthy", note: "", crit: 0, high: 0, ...over }] });
    expect(cost({ lesser: 0, fullyChecked: true })).toContain("Nothing outstanding.");
    expect(cost({ lesser: 2, fullyChecked: true })).toContain("Nothing critical or high.");
    // An agent that never ran, a run older than the report's window and a refused AWS read all leave
    // the pillar "healthy".
    expect(cost({ lesser: 0, fullyChecked: false })).toContain("Nothing outstanding in what was checked.");
    expect(cost({ lesser: 2, fullyChecked: false })).toContain("Nothing critical or high in what was checked.");
    // A report stored before the two fields says only what its counts show.
    expect(cost({})).toContain("Nothing critical or high.");
  });

  it("does not claim a failed pillar has nothing outstanding, even with zero counts", () => {
    const failedModel: ReportModel = {
      ...model,
      pillars: [
        { pillarId: "security", label: "Security", status: "failed", note: "", crit: 0, high: 0 },
      ],
    };
    const html = render(failedModel);
    expect(html).not.toContain("Nothing outstanding");
    expect(html).toContain("Scan did not complete.");
  });

  it("says no agent has reported when a pillar's status is none", () => {
    const noneModel: ReportModel = {
      ...model,
      pillars: [
        { pillarId: "cost", label: "Cost", status: "none", note: "", crit: 0, high: 0 },
      ],
    };
    const html = render(noneModel);
    expect(html).toContain("No agent has reported yet.");
  });

  it("shows both counts when a pillar has both critical and high findings", () => {
    const bothModel: ReportModel = {
      ...model,
      pillars: [
        { pillarId: "security", label: "Security", status: "risk", note: "", crit: 4, high: 2 },
      ],
    };
    const html = render(bothModel);
    expect(html).toContain("4 critical, 2 high outstanding.");
  });

  it("still shows the model note for a failed pillar, so the status branch cannot swallow real content", () => {
    const failedWithNote: ReportModel = {
      ...model,
      pillars: [
        {
          pillarId: "security",
          label: "Security",
          status: "failed",
          note: "Bedrock was unreachable this run.",
          crit: 0,
          high: 0,
        },
      ],
    };
    const html = render(failedWithNote);
    expect(html).toContain("Bedrock was unreachable this run.");
    expect(html).not.toContain("Scan did not complete.");
  });

  it("shows both the incomplete-scan wording and the counts when a failed pillar carries a sibling agent's real findings", () => {
    const failedWithCounts: ReportModel = {
      ...model,
      pillars: [
        { pillarId: "security", label: "Security", status: "failed", note: "", crit: 1, high: 2 },
      ],
    };
    const html = render(failedWithCounts);
    expect(html).toContain("Scan did not complete.");
    expect(html).toContain("1 critical, 2 high outstanding.");
  });

  it("shows only the incomplete-scan wording when a failed pillar has zero counts", () => {
    const failedNoCounts: ReportModel = {
      ...model,
      pillars: [
        { pillarId: "security", label: "Security", status: "failed", note: "", crit: 0, high: 0 },
      ],
    };
    const html = render(failedNoCounts);
    expect(html).toContain("Scan did not complete.");
    expect(html).not.toContain("outstanding.");
  });
});

describe("ReportView priorities", () => {
  it("links each priority into the findings behind it, every id", () => {
    // Same href phase 5 gave the Overview's copy of these rows. PriorityRow.agentId is only
    // group[0]'s, so an agent link would drop the rest of a cross-agent priority.
    const html = render({ ...model, priorities: [priority({ findingIds: ["a", "b"] })] });
    expect(html).toContain('href="/findings?ids=a%2Cb"');
  });

  it("renders a priority with no findings as plain text rather than a dead link", () => {
    const html = render({ ...model, priorities: [priority({ findingIds: [] })] });
    expect(html).toContain("Rotate the key");
    expect(html).not.toContain("/findings?ids=");
  });
});

describe("ReportView masthead", () => {
  it("names the page what every other surface calls it", () => {
    const html = render(model);
    expect(html).toContain("Weekly Report");
    expect(html).not.toContain("Account Report");
  });

  it("keeps the account on the meta line, where it belongs", () => {
    const html = render(
      { ...model, account: { label: "111122223333", accountId: "111122223333" } },
      "Acme Retail (111122223333)",
    );
    expect(html).toContain("Acme Retail (111122223333) · Generated");
  });
});

describe("ReportView practice coverage", () => {
  it("shows the coverage line on the same bar the Overview ring measures", () => {
    // in place over CHECKED (in place + gaps + accepted). notVerified and notChecked sit outside
    // the denominator, the same split the framing decision makes everywhere else.
    const html = render({
      ...model,
      practices: { inPlace: 22, gaps: 13, accepted: 2, notVerified: 1, notChecked: 0 },
    });
    expect(html).toContain("22 of 37");
    // Never "in place": an account with no databases passes every database practice.
    expect(html).toContain("Practices with no gaps");
  });

  it("renders no coverage line for a report composed before the field existed", () => {
    // Absent means unknown, never zero. An older archived report must not claim "0 of 0".
    const html = render({ ...model, practices: undefined });
    expect(html).not.toContain("Practices with no gaps");
  });
});
