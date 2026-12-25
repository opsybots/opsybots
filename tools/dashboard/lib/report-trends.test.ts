// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  buildTrendCharts,
  MIN_TREND_POINTS,
  sharesSummingTo100,
  trendEndpoints,
  type TrendPoint,
} from "./report-trends";
import type { PillarId } from "./pillars";

function pt(over: Partial<TrendPoint> & { date: string }): TrendPoint {
  return {
    date: over.date,
    criticals: over.criticals ?? 0,
    highs: over.highs ?? 0,
    costUsd: over.costUsd ?? null,
    status: over.status ?? "healthy",
    pillars: over.pillars ?? null,
  };
}

function pl(pillarId: PillarId, crit: number, high: number) {
  return { pillarId, crit, high };
}

describe("buildTrendCharts", () => {
  it("flags insufficient history below the threshold", () => {
    const two = [pt({ date: "2026-07-01" }), pt({ date: "2026-07-02" })];
    expect(buildTrendCharts(two).hasEnoughForTrend).toBe(false);
    expect(MIN_TREND_POINTS).toBe(3);
  });

  it("passes posture counts through oldest-first", () => {
    const c = buildTrendCharts([
      pt({ date: "2026-07-01", highs: 1, criticals: 0 }),
      pt({ date: "2026-07-02", highs: 2, criticals: 1 }),
      pt({ date: "2026-07-03", highs: 0, criticals: 0 }),
    ]);
    expect(c.hasEnoughForTrend).toBe(true);
    expect(c.posture).toEqual([
      { date: "2026-07-01", highs: 1, criticals: 0 },
      { date: "2026-07-02", highs: 2, criticals: 1 },
      { date: "2026-07-03", highs: 0, criticals: 0 },
    ]);
  });

  it("carries savings forward across null days and drops leading nulls", () => {
    const c = buildTrendCharts([
      pt({ date: "2026-07-01", costUsd: null }), // dropped (before first value)
      pt({ date: "2026-07-02", costUsd: 500 }),
      pt({ date: "2026-07-03", costUsd: null }), // carries 500
      pt({ date: "2026-07-04", costUsd: 700 }),
      pt({ date: "2026-07-05", costUsd: null }), // carries 700
    ]);
    expect(c.savings).toEqual([
      { date: "2026-07-02", usd: 500 },
      { date: "2026-07-03", usd: 500 },
      { date: "2026-07-04", usd: 700 },
      { date: "2026-07-05", usd: 700 },
    ]);
  });

  it("aggregates pillar concentration ranked by total with shares summing to 100", () => {
    const c = buildTrendCharts([
      pt({ date: "2026-07-01", pillars: [pl("security", 2, 1), pl("cost", 0, 1)] }),
      pt({ date: "2026-07-02", pillars: [pl("security", 1, 1), pl("cost", 0, 1)] }),
      pt({ date: "2026-07-03", pillars: [pl("security", 0, 0), pl("cost", 0, 0)] }),
    ]);
    expect(c.hasConcentration).toBe(true);
    // security total = 2+1+1+1 = 5, cost total = 1+1 = 2, grand = 7
    expect(c.concentration.map((r) => r.pillarId)).toEqual(["security", "cost"]);
    expect(c.concentration[0]!.total).toBe(5);
    expect(Math.round(c.concentration[0]!.sharePct)).toBe(71); // 5/7
    expect(c.concentration[0]!.avgPerDay).toBeCloseTo(5 / 3, 5); // avg over the 3 pillar-days
    const shareSum = c.concentration.reduce((s, r) => s + r.sharePct, 0);
    expect(Math.round(shareSum)).toBe(100);
  });

  it("drops zero-risk pillars from concentration", () => {
    const c = buildTrendCharts([
      pt({ date: "2026-07-01", pillars: [pl("security", 1, 0), pl("cost", 0, 0)] }),
      pt({ date: "2026-07-02", pillars: [pl("security", 1, 0), pl("cost", 0, 0)] }),
      pt({ date: "2026-07-03", pillars: [pl("security", 1, 0), pl("cost", 0, 0)] }),
    ]);
    expect(c.concentration.map((r) => r.pillarId)).toEqual(["security"]);
  });

  it("has no concentration when every day lacks pillar data", () => {
    const c = buildTrendCharts([
      pt({ date: "2026-07-01" }),
      pt({ date: "2026-07-02" }),
      pt({ date: "2026-07-03" }),
    ]);
    expect(c.hasConcentration).toBe(false);
    expect(c.concentration).toEqual([]);
  });

  it("handles empty input", () => {
    const c = buildTrendCharts([]);
    expect(c.hasEnoughForTrend).toBe(false);
    expect(c.posture).toEqual([]);
    expect(c.savings).toEqual([]);
    expect(c.hasConcentration).toBe(false);
  });
});

describe("trendEndpoints", () => {
  it("reads the first and last value of the series", () => {
    const series = [{ n: 62 }, { n: 71 }, { n: 58 }];
    expect(trendEndpoints(series, (p) => p.n)).toEqual({ first: 62, last: 58 });
  });

  it("reports a single point as unchanged rather than as a move", () => {
    expect(trendEndpoints([{ n: 12 }], (p) => p.n)).toEqual({ first: 12, last: 12 });
  });

  it("returns null for an empty series, so a caller renders no label at all", () => {
    expect(trendEndpoints([], (p: { n: number }) => p.n)).toBeNull();
  });
});

describe("sharesSummingTo100 (#790)", () => {
  const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);

  it("adds up to 100 where rounding each share on its own gives 99", () => {
    // 33.3 three times: Math.round gives 33 + 33 + 33.
    const out = sharesSummingTo100([1, 1, 1]);
    expect(sum(out)).toBe(100);
    expect([...out].sort()).toEqual([33, 33, 34]);
  });

  it("adds up to 100 where rounding each share on its own gives 101", () => {
    // 12.5, 12.5, 25, 50: Math.round gives 13 + 13 + 25 + 50.
    const out = sharesSummingTo100([1, 1, 2, 4]);
    expect(sum(out)).toBe(100);
    expect(out.slice(2)).toEqual([25, 50]);
    expect([...out.slice(0, 2)].sort()).toEqual([12, 13]);
  });

  it("keeps every share within one point of its exact value, so no row is distorted to balance the total", () => {
    const weights = [7, 5, 3, 3, 1, 1];
    const total = sum(weights);
    const out = sharesSummingTo100(weights);
    expect(sum(out)).toBe(100);
    out.forEach((v, i) => {
      const exact = (weights[i]! / total) * 100;
      expect(v === Math.floor(exact) || v === Math.ceil(exact), `${v} for ${exact}`).toBe(true);
    });
  });

  it("leaves shares that are already whole alone", () => {
    expect(sharesSummingTo100([1, 3])).toEqual([25, 75]);
    expect(sharesSummingTo100([5])).toEqual([100]);
  });

  it("shows 0 everywhere in a week with no risk, and nothing for no rows", () => {
    expect(sharesSummingTo100([0, 0, 0])).toEqual([0, 0, 0]);
    expect(sharesSummingTo100([])).toEqual([]);
  });

  it("breaks a tie toward the earlier row, so the larger pillar (rows sort by total) takes the point", () => {
    expect(sharesSummingTo100([1, 1, 1])).toEqual([34, 33, 33]);
  });
});
