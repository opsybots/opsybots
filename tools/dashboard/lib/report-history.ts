// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { AccountContext } from "@/lib/aws/client";
import type { AgentStatus } from "@/lib/pillars";
import type { ReportModel } from "@/lib/brief-compose";
import { liveReportArchive, type ReportArchive, type ArchivedReport } from "@/lib/aws/report-archive";
import { buildFindingsTrend, type FindingsTrend } from "@/lib/findings-trend";
import { weekStartOf } from "@/lib/week";

export interface ReportListItem {
  snapshotDate: string;
  status: AgentStatus;
  criticals: number;
  highs: number;
  costUsd: number | null;
  verdict: string;
  /** Critical plus high, against the report before this one. Null when there is none to compare. */
  change: number | null;
}

const openRisk = (a: ArchivedReport) => a.report.stats.criticals + a.report.stats.highs;

function toListItem(a: ArchivedReport, before: ArchivedReport | undefined): ReportListItem {
  return {
    snapshotDate: a.weekStart,
    status: a.report.posture.status,
    criticals: a.report.stats.criticals,
    highs: a.report.stats.highs,
    costUsd: a.report.stats.costUsd,
    verdict: a.report.executive.verdict,
    change: before ? openRisk(a) - openRisk(before) : null,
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
  /** Null with too few reports to draw, and on a "Load older" page. */
  trend: FindingsTrend | null;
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
 * chart's 26 with room to spare.
 *
 * A listing that fails THROWS, and the page shows the error banner. It used to become an empty
 * list, so an account whose bucket could not be read was told it had no reports yet.
 */
export async function loadReportsPage(
  ctx: AccountContext,
  now: Date,
  opts: { before?: string } = {},
  deps: HistoryDeps = liveDeps(),
): Promise<ReportsPage> {
  if (!ctx.accountId) return { items: [], nextBefore: null, trend: null, current: null };

  const { items: fetched, nextBefore } = await deps.archive.listReports(ctx, {
    limit: REPORT_PAGE_SIZE,
    before: opts.before,
  });
  // Newest first, so the report before this one is the next in the list.
  const items = fetched.map((a, i) => toListItem(a, fetched[i + 1]));
  if (opts.before) return { items, nextBefore, trend: null, current: null };

  const week = weekStartOf(now);
  const trend = buildFindingsTrend(
    fetched.map((a) => ({
      week: a.weekStart,
      criticals: a.report.stats.criticals,
      highs: a.report.stats.highs,
    })),
    week,
  );
  const current = fetched.find((a) => a.weekStart === week)?.report ?? null;
  return { items, nextBefore, trend, current };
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
