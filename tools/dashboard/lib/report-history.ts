// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { AccountContext } from "@/lib/aws/client";
import type { AgentStatus } from "@/lib/pillars";
import type { ReportModel } from "@/lib/brief-compose";
import { liveReportArchive, type ReportArchive, type ArchivedReport } from "@/lib/aws/report-archive";
import { TREND_WINDOW_DAYS, type TrendPoint } from "@/lib/report-trends";
import { weekStartOf } from "@/lib/week";

export interface ReportListItem {
  snapshotDate: string;
  status: AgentStatus;
  criticals: number;
  highs: number;
  costUsd: number | null;
  verdict: string;
}

const DAY_MS = 24 * 60 * 60 * 1000;
function sinceDate(now: Date): string {
  return new Date(now.getTime() - TREND_WINDOW_DAYS * DAY_MS).toISOString().slice(0, 10);
}

function toListItem(a: ArchivedReport): ReportListItem {
  return {
    snapshotDate: a.weekStart,
    status: a.report.posture.status,
    criticals: a.report.stats.criticals,
    highs: a.report.stats.highs,
    costUsd: a.report.stats.costUsd,
    verdict: a.report.executive.verdict,
  };
}

function toTrendPoint(a: ArchivedReport): TrendPoint {
  return {
    date: a.weekStart,
    criticals: a.report.stats.criticals,
    highs: a.report.stats.highs,
    costUsd: a.report.stats.costUsd,
    status: a.report.posture.status,
    pillars: a.report.pillars.map((p) => ({ pillarId: p.pillarId, crit: p.crit, high: p.high })),
  };
}

/**
 * One /reports render's worth of archive reads. Nothing in this file generates a brief: pages read
 * what is archived and the Regenerate action asks the jobs Lambda for a new one
 * (the reports read-only and Regenerate spec, 4.1). The static guard
 * in lib/no-page-generation.test.ts fails the build if a generating symbol comes back here.
 */
export interface ReportsPage {
  items: ReportListItem[];
  nextBefore: string | null;
  /** Oldest-first, or null on a "Load older" page, which renders no trends. */
  trends: TrendPoint[] | null;
  /** This week's archived snapshot when the first page holds it, else null. Null on a paged view. */
  current: ReportModel | null;
}

export const REPORT_PAGE_SIZE = 52;

export interface HistoryDeps {
  archive: Pick<ReportArchive, "getReport" | "listReports">;
}

function liveDeps(): HistoryDeps {
  return { archive: liveReportArchive };
}

/**
 * The list, the trends and this week's snapshot from ONE listing (D5). It used to list the prefix
 * and fetch up to 52 bodies for the list, then list again and re-fetch up to 16 of the same objects
 * for the trends, on every page including "Load older". A first page of 52 weeks covers the
 * TREND_WINDOW_DAYS window with room to spare, and both are newest-first.
 */
export async function loadReportsPage(
  ctx: AccountContext,
  now: Date,
  opts: { before?: string } = {},
  deps: HistoryDeps = liveDeps(),
): Promise<ReportsPage> {
  if (!ctx.accountId) return { items: [], nextBefore: null, trends: opts.before ? null : [], current: null };

  const { items: fetched, nextBefore } = await deps.archive
    .listReports(ctx, { limit: REPORT_PAGE_SIZE, before: opts.before })
    .catch(() => ({ items: [] as ArchivedReport[], nextBefore: null }));
  const items = fetched.map(toListItem);
  if (opts.before) return { items, nextBefore, trends: null, current: null };

  const since = sinceDate(now);
  // listReports is newest-first; buildTrendCharts wants oldest-first.
  const trends = fetched.filter((a) => a.weekStart >= since).map(toTrendPoint).reverse();
  const week = weekStartOf(now);
  const current = fetched.find((a) => a.weekStart === week)?.report ?? null;
  return { items, nextBefore, trends, current };
}

/**
 * Every week, the current one included, is read straight from the archive. A current week with
 * no report returns null and the page says "not generated yet"; it never generates inline (4.1).
 */
export async function loadReportForDate(
  ctx: AccountContext,
  date: string,
  deps: HistoryDeps = liveDeps(),
): Promise<ReportModel | null> {
  if (!ctx.accountId) return null;
  return deps.archive.getReport(date, ctx).catch(() => null);
}
