// SPDX-License-Identifier: Apache-2.0
// The one chart on /reports: open critical and high findings, week by week. Pure, no I/O.
import { weekLabelOf } from "@/lib/week";

/** Half a year. Reports are weekly, so the 30 days this used to cover held five at the most. */
export const TREND_WEEKS = 26;
/** Two columns are a comparison, not a trend, and the list below already shows both. */
export const MIN_TREND_REPORTS = 3;

export interface TrendReport {
  /** The Monday the report is for, YYYY-MM-DD. */
  week: string;
  criticals: number;
  highs: number;
}

export interface TrendWeek {
  week: string;
  /** "December 28" */
  day: string;
  /** Set on the first column of a month: "Dec". */
  month: string | null;
  /** Null when no report was archived for this week: a gap, never a zero. */
  counts: { criticals: number; highs: number; total: number } | null;
}

export interface FindingsTrend {
  weeks: TrendWeek[];
  /** Axis values from 0 up. The last one is the top of the plot. */
  ticks: number[];
  summary: string;
}

const DAY_MS = 24 * 60 * 60 * 1000;

function addWeeks(week: string, n: number): string {
  return new Date(Date.parse(`${week}T00:00:00Z`) + n * 7 * DAY_MS).toISOString().slice(0, 10);
}

/** The oldest week the chart covers, counting `week` itself. */
export function trendStart(week: string): string {
  return addWeeks(week, -(TREND_WEEKS - 1));
}

/** Whole-number steps, at most four of them, reaching `max`. No step reaches a `max` that is not
 *  finite, so the search would never end. */
export function axisTicks(max: number): number[] {
  if (!Number.isFinite(max)) return [0, 1];
  let step = 1;
  for (let base = 1; ; base *= 10) {
    const fit = [1, 2, 5].map((m) => m * base).find((s) => Math.ceil(max / s) <= 4);
    if (fit !== undefined) {
      step = fit;
      break;
    }
  }
  const top = Math.max(1, Math.ceil(max / step));
  return Array.from({ length: top + 1 }, (_, i) => i * step);
}

const dayOf = (week: string) => weekLabelOf(week).replace(/^Week of /, "");

/** What the chart shows, in words: the latest count, the change from the report before it, the peak. */
function summarize(reported: TrendReport[], thisWeek: string): string {
  const total = (r: TrendReport) => r.criticals + r.highs;
  const last = reported[reported.length - 1]!;
  const before = reported[reported.length - 2]!;
  const when = last.week === thisWeek ? "this week" : `in the week of ${dayOf(last.week)}`;
  const since = before.week === addWeeks(last.week, -1) ? "the week before" : `the week of ${dayOf(before.week)}`;
  const diff = total(last) - total(before);
  const change =
    diff === 0 ? `the same as ${since}` : `${Math.abs(diff)} ${diff < 0 ? "fewer" : "more"} than ${since}`;
  const peak = reported.reduce((a, b) => (total(b) > total(a) ? b : a));
  const most =
    total(peak) > total(last) && peak !== before ? ` The most was ${total(peak)}, in the week of ${dayOf(peak.week)}.` : "";
  return `${total(last)} open ${when}, ${change}.${most}`;
}

/** `reports` in any order. Null when there are too few to show a trend. */
export function buildFindingsTrend(reports: TrendReport[], thisWeek: string): FindingsTrend | null {
  const start = trendStart(thisWeek);
  const reported = reports
    .filter((r) => r.week >= start && r.week <= thisWeek)
    .sort((a, b) => a.week.localeCompare(b.week));
  if (reported.length < MIN_TREND_REPORTS) return null;

  const byWeek = new Map(reported.map((r) => [r.week, r]));
  const weeks: TrendWeek[] = [];
  for (let week = reported[0]!.week; week <= thisWeek; week = addWeeks(week, 1)) {
    const r = byWeek.get(week);
    const newMonth = weeks.length === 0 || weeks[weeks.length - 1]!.week.slice(0, 7) !== week.slice(0, 7);
    weeks.push({
      week,
      day: dayOf(week),
      month: newMonth
        ? new Date(`${week}T00:00:00Z`).toLocaleDateString("en-US", { month: "short", timeZone: "UTC" })
        : null,
      counts: r ? { criticals: r.criticals, highs: r.highs, total: r.criticals + r.highs } : null,
    });
  }
  // A first month with only a column or two would print its name on top of the next one.
  const second = weeks.findIndex((w, i) => i > 0 && w.month !== null);
  if (second > 0 && second < 3) weeks[0]!.month = null;

  const max = Math.max(...reported.map((r) => r.criticals + r.highs));
  return { weeks, ticks: axisTicks(max), summary: summarize(reported, thisWeek) };
}
