// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ReportTrends } from "./report-charts";
import type { ConcentrationRow, TrendCharts } from "@/lib/report-trends";

function charts(over: Partial<TrendCharts> = {}): TrendCharts {
  return {
    hasEnoughForTrend: true,
    posture: [
      { date: "2026-06-01", criticals: 2, highs: 8 },
      { date: "2026-06-15", criticals: 1, highs: 4 },
    ],
    savings: [
      { date: "2026-06-01", usd: 1704 },
      { date: "2026-06-15", usd: 1852 },
    ],
    concentration: [
      {
        pillarId: "security",
        label: "Security",
        crit: 2,
        high: 4,
        total: 6,
        sharePct: 60,
        avgPerDay: 1,
      },
    ],
    hasConcentration: true,
    ...over,
  };
}

function html(c: TrendCharts = charts()) {
  return renderToStaticMarkup(ReportTrends({ charts: c }));
}

/** The percentages the Risk by pillar column prints, in row order. */
function shownShares(out: string): number[] {
  return [...out.matchAll(/>(\d+)%</g)].map((m) => Number(m[1]));
}

function row(pillarId: ConcentrationRow["pillarId"], total: number, grand: number): ConcentrationRow {
  return { pillarId, label: pillarId, crit: 0, high: total, total, sharePct: (total / grand) * 100, avgPerDay: 1 };
}

describe("ReportTrends", () => {
  it("prints risk-by-pillar shares that add up to 100 where rounding each alone gives 99 (#790)", () => {
    const concentration = [row("security", 1, 3), row("cost", 1, 3), row("availability", 1, 3)];
    const shown = shownShares(html(charts({ concentration })));
    expect(shown).toHaveLength(3);
    expect(shown.reduce((a, b) => a + b, 0)).toBe(100);
  });

  it("prints risk-by-pillar shares that add up to 100 where rounding each alone gives 101 (#790)", () => {
    const concentration = [row("security", 4, 8), row("cost", 2, 8), row("availability", 1, 8), row("performance", 1, 8)];
    const shown = shownShares(html(charts({ concentration })));
    expect(shown).toHaveLength(4);
    expect(shown.reduce((a, b) => a + b, 0)).toBe(100);
  });

  it("keeps the unrounded share for the bar width (#790)", () => {
    const concentration = [row("security", 1, 3), row("cost", 1, 3), row("availability", 1, 3)];
    expect(html(charts({ concentration }))).toContain(`width:${(1 / 3) * 100}%`);
  });

  it("labels the posture endpoints, so a figure can actually be read off the chart", () => {
    // criticals + highs: 10 at the start of the window, 5 at the end.
    expect(html()).toContain("10 to 5");
  });

  it("labels the savings endpoints in dollars", () => {
    const out = html();
    expect(out).toContain("$1,704/mo");
    expect(out).toContain("$1,852/mo");
  });

  it("says what the risk-by-pillar percentages are a share of", () => {
    expect(html()).toContain("share of critical and high findings");
  });

  it("renders no endpoint label when there is no series to read one from", () => {
    // "0 to 0" would be a measurement nobody took.
    const out = html(charts({ hasEnoughForTrend: false, posture: [], savings: [] }));
    expect(out).not.toContain(" to ");
  });
});
