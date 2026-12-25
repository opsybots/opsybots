// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { WeeklyBrief } from "./weekly-brief";
import type { OverviewBrief } from "@/lib/brief-ensure";
import type { Brief } from "@/lib/brief";

const FALLBACK = {
  isEmpty: false,
  ranCount: 9,
  totalAgents: 9,
  criticals: 2,
  highs: 5,
  callout: null,
} as unknown as Brief;

function overview(over: Partial<OverviewBrief> = {}): OverviewBrief {
  return {
    input: {
      dateLine: "Week of June 15",
      weekStart: "2026-06-15",
      stats: {
        ranCount: 9,
        totalAgents: 9,
        criticals: 2,
        highs: 5,
        costUsd: 1852,
        actionableTotal: 7,
        runCostUsd: 0.23,
      },
    } as unknown as OverviewBrief["input"],
    executive: { verdict: "Mostly steady.", paragraphs: ["First paragraph."], complianceClause: null },
    technical: { paragraphs: ["Technical paragraph."] },
    priorities: [
      { title: "Rotate the key", rationale: "Standing credential risk.", findingIds: ["a", "b"] },
      { title: "Close the bucket", rationale: "Data exposure.", findingIds: ["c"] },
    ],
    ...over,
  };
}

function html(o: OverviewBrief = overview()) {
  return renderToStaticMarkup(createElement(WeeklyBrief, { overview: o, fallback: FALLBACK }));
}

describe("WeeklyBrief ranked actions", () => {
  it("shows each action's title and rationale", () => {
    const out = html();
    expect(out).toContain("Rotate the key");
    expect(out).toContain("Standing credential risk.");
  });

  it("links each action into the findings behind it, every id, not just the first agent's", () => {
    expect(html()).toContain("/findings?ids=a%2Cb");
  });

  it("renders no action list when the brief has no priorities", () => {
    expect(html(overview({ priorities: [] }))).not.toContain("/findings?ids=");
  });

  it("keeps the Weekly Report and Findings buttons", () => {
    const out = html();
    expect(out).toContain("/reports/2026-06-15");
    expect(out).toContain("/findings?focus=actionable");
  });

  it("shows no actions beside the mechanical fallback, which has no narrative to rank against", () => {
    const out = html(overview({ executive: null, technical: null, priorities: [] }));
    expect(out).not.toContain("/findings?ids=");
  });
});

/**
 * The chip is conditional, and both directions matter. It looks redundant beside the Best
 * Practices card's "Coverage: N agents", which is why it was nearly deleted outright, but that
 * line is views.length: this chip's DENOMINATOR. The numerator appears nowhere else on the
 * Overview, so the sub-parity case has to keep rendering.
 */
describe("WeeklyBrief fleet coverage chip", () => {
  function withStats(over: Record<string, unknown>) {
    const base = overview();
    return html({
      ...base,
      input: {
        ...base.input,
        stats: { ...base.input.stats, ...over },
      } as OverviewBrief["input"],
    });
  }

  it("hides the agents-ran chip when the whole fleet reported", () => {
    expect(withStats({ ranCount: 9, totalAgents: 9 })).not.toContain("agents ran");
  });

  it("still shows it, in the attention tone, when an agent did not report", () => {
    const out = withStats({ ranCount: 7, totalAgents: 9 });
    expect(out).toContain("7 / 9 agents ran");
    expect(out).toContain("text-status-attention");
  });
});
