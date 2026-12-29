// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { axisTicks, buildFindingsTrend, trendStart, TREND_WEEKS, type TrendReport } from "./findings-trend";

const r = (week: string, criticals: number, highs: number): TrendReport => ({ week, criticals, highs });
const THIS_WEEK = "2026-12-28";

describe("buildFindingsTrend", () => {
  it("is null below three reports, where the list already says everything", () => {
    expect(buildFindingsTrend([r("2026-12-21", 0, 2), r(THIS_WEEK, 0, 1)], THIS_WEEK)).toBeNull();
    expect(buildFindingsTrend([], THIS_WEEK)).toBeNull();
  });

  it("covers half a year and drops anything older or later", () => {
    expect(TREND_WEEKS).toBe(26);
    expect(trendStart(THIS_WEEK)).toBe("2026-07-06");
    const t = buildFindingsTrend(
      [r("2026-06-29", 9, 9), r("2026-07-06", 1, 0), r("2026-12-21", 0, 2), r(THIS_WEEK, 0, 1), r("2027-01-04", 9, 9)],
      THIS_WEEK,
    )!;
    expect(t.weeks).toHaveLength(26);
    expect(t.weeks[0]!.week).toBe("2026-07-06");
    expect(t.weeks[25]!.week).toBe(THIS_WEEK);
    expect(t.ticks.at(-1)).toBeLessThan(9);
  });

  it("starts at the first report, so a new account is not half a year of blanks", () => {
    const t = buildFindingsTrend([r("2026-12-14", 0, 3), r("2026-12-21", 0, 2), r(THIS_WEEK, 0, 1)], THIS_WEEK)!;
    expect(t.weeks.map((w) => w.week)).toEqual(["2026-12-14", "2026-12-21", THIS_WEEK]);
  });

  it("leaves a gap for a week with no report, and never draws it as zero", () => {
    const t = buildFindingsTrend([r("2026-12-07", 0, 3), r("2026-12-21", 0, 0), r(THIS_WEEK, 0, 1)], THIS_WEEK)!;
    expect(t.weeks[1]).toMatchObject({ week: "2026-12-14", counts: null });
    expect(t.weeks[2]!.counts).toEqual({ criticals: 0, highs: 0, total: 0 });
  });

  it("names each month once, and not where two names would touch", () => {
    const t = buildFindingsTrend(
      [r("2026-10-26", 0, 1), r("2026-11-02", 0, 1), r("2026-11-30", 0, 1), r("2026-12-07", 0, 1)],
      "2026-12-07",
    )!;
    expect(t.weeks.map((w) => w.month)).toEqual([null, "Nov", null, null, null, null, "Dec"]);
  });
});

describe("the sentence above the chart", () => {
  const summary = (reports: TrendReport[], week = THIS_WEEK) => buildFindingsTrend(reports, week)!.summary;

  it("gives the latest count, the change and the peak", () => {
    expect(summary([r("2026-07-13", 8, 6), r("2026-12-21", 0, 10), r(THIS_WEEK, 0, 6)])).toBe(
      "6 open this week, 4 fewer than the week before. The most was 14, in the week of July 13.",
    );
  });

  it("does not repeat a peak the change already implies, or one that is the latest week", () => {
    expect(summary([r("2026-12-14", 0, 2), r("2026-12-21", 0, 9), r(THIS_WEEK, 0, 6)])).toBe(
      "6 open this week, 3 fewer than the week before.",
    );
    expect(summary([r("2026-12-14", 0, 2), r("2026-12-21", 0, 2), r(THIS_WEEK, 1, 6)])).toBe(
      "7 open this week, 5 more than the week before.",
    );
  });

  it("says so when nothing moved", () => {
    expect(summary([r("2026-12-14", 0, 2), r("2026-12-21", 0, 2), r(THIS_WEEK, 0, 2)])).toBe(
      "2 open this week, the same as the week before.",
    );
  });

  it("names the weeks when this week or the one before it has no report", () => {
    expect(summary([r("2026-12-07", 0, 3), r("2026-12-14", 0, 5), r("2026-12-21", 0, 4)])).toBe(
      "4 open in the week of December 21, 1 fewer than the week before.",
    );
    expect(summary([r("2026-11-30", 0, 3), r("2026-12-07", 0, 5), r("2026-12-21", 0, 4)])).toBe(
      "4 open in the week of December 21, 1 fewer than the week of December 7.",
    );
  });
});

describe("axisTicks", () => {
  it.each([
    [0, [0, 1]],
    [1, [0, 1]],
    [3, [0, 1, 2, 3]],
    [14, [0, 5, 10, 15]],
    [37, [0, 10, 20, 30, 40]],
    [140, [0, 50, 100, 150]],
  ])("reaches %i in whole numbers", (max, ticks) => {
    expect(axisTicks(max)).toEqual(ticks);
  });

  it("ends for a number no step can reach", () => {
    expect(axisTicks(1e308 + 1e308)).toEqual([0, 1]);
    expect(axisTicks(NaN)).toEqual([0, 1]);
  });
});
