// SPDX-License-Identifier: Apache-2.0
// Pure aggregation of stored weekly reports into chart-ready trend data. No I/O.
import type { AgentStatus, PillarId } from "@/lib/pillars";
import { PILLARS } from "@/lib/pillars";

export const TREND_WINDOW_DAYS = 30;
export const MIN_TREND_POINTS = 3;

export interface TrendPoint {
  date: string; // YYYY-MM-DD
  criticals: number;
  highs: number;
  costUsd: number | null;
  status: AgentStatus;
  pillars: { pillarId: PillarId; crit: number; high: number }[] | null; // null for pre-change artifacts
}

export interface PosturePoint {
  date: string;
  highs: number;
  criticals: number;
}

export interface SavingsPoint {
  date: string;
  usd: number;
}

export interface ConcentrationRow {
  pillarId: PillarId;
  label: string;
  crit: number;
  high: number;
  total: number;
  sharePct: number; // 0..100, share of total risk over the window, unrounded (bar width; print via sharesSummingTo100)
  avgPerDay: number; // over days that had pillar data
}

export interface TrendCharts {
  hasEnoughForTrend: boolean;
  posture: PosturePoint[];
  savings: SavingsPoint[];
  concentration: ConcentrationRow[];
  hasConcentration: boolean;
}

function pillarLabel(id: PillarId): string {
  return PILLARS.find((p) => p.id === id)?.label ?? id;
}

/** points MUST be oldest-first. */
export function buildTrendCharts(points: TrendPoint[]): TrendCharts {
  const posture: PosturePoint[] = points.map((p) => ({
    date: p.date,
    highs: p.highs,
    criticals: p.criticals,
  }));

  // Savings: cost agent runs weekly, so most days are null. Carry the last known
  // value forward across nulls; emit nothing before the first known value.
  const savings: SavingsPoint[] = [];
  let last: number | null = null;
  for (const p of points) {
    if (p.costUsd !== null) last = p.costUsd;
    if (last !== null) savings.push({ date: p.date, usd: last });
  }

  // Concentration: sum crit/high per pillar across days that carry pillar data.
  const withPillars = points.filter((p) => p.pillars !== null);
  const totals = new Map<PillarId, { crit: number; high: number }>();
  for (const p of withPillars) {
    for (const pl of p.pillars!) {
      const acc = totals.get(pl.pillarId) ?? { crit: 0, high: 0 };
      acc.crit += pl.crit;
      acc.high += pl.high;
      totals.set(pl.pillarId, acc);
    }
  }
  const pillarDays = withPillars.length;
  const rows: ConcentrationRow[] = [...totals.entries()]
    .map(([pillarId, c]) => {
      const total = c.crit + c.high;
      return {
        pillarId,
        label: pillarLabel(pillarId),
        crit: c.crit,
        high: c.high,
        total,
        sharePct: 0,
        avgPerDay: pillarDays ? total / pillarDays : 0,
      };
    })
    .filter((r) => r.total > 0);
  const grand = rows.reduce((s, r) => s + r.total, 0);
  for (const r of rows) r.sharePct = grand ? (r.total / grand) * 100 : 0;
  rows.sort((a, b) => b.total - a.total);

  return {
    hasEnoughForTrend: points.length >= MIN_TREND_POINTS,
    posture,
    savings,
    concentration: rows,
    hasConcentration: rows.length > 0,
  };
}

/**
 * Whole-number percentages of `weights` that add up to exactly 100 whenever any weight is positive,
 * by largest remainder: each share is rounded down, then the points still missing go to the largest
 * remainders, a tie to the earlier entry. Rounding each share on its own lets the Risk by pillar
 * column print 99 or 101 (#790), on the report a customer prints and forwards. Every value stays
 * within one point of its exact share. No positive weight (a week with no risk) gives 0 everywhere.
 *
 * Multiplies before dividing, so integer weights (pillar totals) give exact whole shares exactly.
 */
export function sharesSummingTo100(weights: number[]): number[] {
  const grand = weights.reduce((s, w) => s + w, 0);
  if (!(grand > 0)) return weights.map(() => 0);
  const exact = weights.map((w) => (w * 100) / grand);
  const out = exact.map((e) => Math.floor(e));
  let missing = 100 - out.reduce((s, v) => s + v, 0);
  const byRemainder = exact
    .map((e, i) => ({ i, rem: e - out[i]! }))
    .sort((a, b) => b.rem - a.rem || a.i - b.i);
  for (const { i } of byRemainder) {
    if (missing <= 0) break;
    out[i]! += 1;
    missing -= 1;
  }
  return out;
}

/**
 * First and last value of a series, for the label under a sparkline.
 *
 * The charts had no axis, no values and no scale, so no figure could be read off them, on the one
 * page whose credibility rests on precision (spec section 4). Labelling the endpoints adds the
 * numbers without throwing away the shape.
 *
 * Null for an empty series, so the caller renders no label rather than "0 to 0", which would be a
 * measurement nobody took.
 */
export function trendEndpoints<T>(
  series: T[],
  value: (p: T) => number,
): { first: number; last: number } | null {
  if (series.length === 0) return null;
  return { first: value(series[0]!), last: value(series[series.length - 1]!) };
}
