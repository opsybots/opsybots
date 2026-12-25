// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { ExecutiveOverview, type ExecutiveOverviewProps } from "./executive-overview";
import type { PillarCardView } from "@/lib/pillar-cards";
import type { PracticeCardView } from "@/lib/practice-card";
import type { OverviewBrief } from "@/lib/brief-ensure";

function card(over: Partial<PillarCardView> = {}): PillarCardView {
  return {
    id: "security",
    label: "Security",
    href: "/fleet?pillar=security",
    status: "attention",
    deployed: true,
    allAgentsRan: true,
    allAgentsCurrent: true,
    allAgentsVerified: true,
    hero: { value: "11", label: "high" },
    heroTone: "attention",
    severityCounts: { critical: 0, high: 11, medium: 20, low: 0, info: 0 },
    findingsCount: 31,
    agentCount: 4,
    regionCount: 1,
    lastRunRelative: "2h ago",
    agents: [
      {
        agentId: "iam-auditor",
        displayName: "IAM Auditor",
        href: "/agents/iam-auditor",
        chips: [{ label: "2 med", tone: "muted" }],
        note: null,
      },
    ],
    ...over,
  };
}

const overview = (over: Partial<OverviewBrief> = {}): OverviewBrief =>
  ({
    input: { dateLine: "Week of December 14", weekStart: "2026-12-14" },
    executive: { verdict: "The account needs attention on security.", paragraphs: ["Long prose."] },
    technical: { paragraphs: ["Technical prose."] },
    priorities: [
      { title: "Reverse the anonymous bucket access", rationale: "Because.", findingIds: ["a"] },
    ],
    ...over,
  }) as unknown as OverviewBrief;

const practices: PracticeCardView = {
  checked: 46,
  arcs: [
    { key: "inPlace", count: 33, label: "33 with no gaps" },
    { key: "gaps", count: 13, label: "13 gaps" },
    { key: "accepted", count: 0, label: "0 accepted" },
  ],
  notVerified: 0,
  notChecked: 0,
  pillars: [{ pillarId: "security", label: "Security", inPlace: 23, checked: 31 }],
  unavailable: false,
};

function render(over: Partial<ExecutiveOverviewProps> = {}): string {
  return renderToStaticMarkup(
    createElement(ExecutiveOverview, {
      cards: [card()],
      overview: overview(),
      fallbackVerdict: "Some attention needed.",
      practices,
      ...over,
    }),
  );
}

describe("ExecutiveOverview", () => {
  it("names pillars, never agents", () => {
    const html = render();
    expect(html).toContain("Security");
    expect(html).not.toContain("IAM Auditor");
    expect(html).not.toContain("/agents/");
  });

  it("leads with the verdict and leaves the brief's paragraphs to the report", () => {
    const html = render();
    expect(html).toContain("The account needs attention on security.");
    expect(html).not.toContain("Long prose.");
    expect(html).not.toContain("Technical prose.");
  });

  it("falls back to the posture headline when the brief has no prose", () => {
    const html = render({ overview: overview({ executive: null, technical: null, priorities: [] }) });
    expect(html).toContain("Some attention needed.");
  });

  it("shows the practice figures once they have loaded", () => {
    const html = render();
    expect(html).toContain("practices with no gaps");
    expect(html).toMatch(/23<\/span> of <span[^>]*>31<\/span> practices with no gaps/);
  });

  it("draws placeholders, not figures, while the practices load", () => {
    const html = render({ practices: "loading" });
    expect(html).not.toContain("practices with no gaps");
    expect(html).toContain("animate-pulse");
  });

  it("draws neither when the practices cannot be read", () => {
    const html = render({ practices: null });
    expect(html).not.toContain("practices with no gaps");
    expect(html).not.toContain("animate-pulse");
  });

  it("links each action into its findings and leaves the rationale out", () => {
    const html = render();
    expect(html).toContain("Reverse the anonymous bucket access");
    expect(html).toContain("/findings?");
    expect(html).not.toContain("Because.");
    expect(html).toContain('href="/reports/2026-12-14"');
  });

  it("keeps the Weekly Report link when there are no actions", () => {
    const html = render({ overview: overview({ priorities: [] }) });
    expect(html).not.toContain("priorities");
    expect(html).toContain('href="/reports/2026-12-14"');
  });
});
