// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { loadReportsPage, loadReportForDate, REPORT_PAGE_SIZE } from "./report-history";
import type { AccountContext } from "@/lib/aws/client";
import type { ReportModel } from "@/lib/brief-compose";
import type { ArchivedReport } from "@/lib/aws/report-archive";
import { weekStartOf } from "@/lib/week";

const NOW = new Date("2026-07-10T12:00:00Z"); // a Friday; this week's Monday is 2026-07-06
const THIS_WEEK = weekStartOf(NOW);

function ctx(over: Partial<AccountContext> = {}): AccountContext {
  return { label: "Acme", accountId: "acct", ...over } as unknown as AccountContext;
}

function model(over: Partial<ReportModel> = {}): ReportModel {
  return {
    generatedAt: "x", dateLine: "x", windowDays: 7, dataVersion: "dv", modelId: "m", degraded: false,
    account: { label: "Acme", accountId: "acct" },
    posture: { status: "risk" } as ReportModel["posture"],
    stats: { criticals: 1, highs: 0, costUsd: null, ranCount: 1, totalAgents: 1, actionableTotal: 1, runCostUsd: 0 },
    executive: { verdict: "v", paragraphs: [], complianceClause: null },
    technical: { paragraphs: [] }, priorities: [],
    pillars: [{ pillarId: "cost", label: "Cost", status: "risk", note: "", crit: 1, high: 0 }],
    pillarDetail: [], ...over,
  };
}

function fakeDeps(over: Partial<{ list: ArchivedReport[]; nextBefore: string | null }> = {}) {
  const items = over.list ?? [
    { weekStart: THIS_WEEK, report: model({ dataVersion: "this-week" }) },
    { weekStart: "2026-06-29", report: model({ dataVersion: "last-week" }) },
  ];
  return {
    archive: {
      getReport: vi.fn(async (w: string) => items.find((a) => a.weekStart === w)?.report ?? null),
      listReports: vi.fn(async () => ({ items, nextBefore: over.nextBefore ?? null })),
    },
  };
}

describe("loadReportsPage", () => {
  it("lists the archive ONCE and derives the list and this week's snapshot from it", async () => {
    const c = ctx();
    const deps = fakeDeps();
    const page = await loadReportsPage(c, NOW, {}, deps);
    // The double read is gone (spec 4.1, D5): one listing serves them all.
    expect(deps.archive.listReports).toHaveBeenCalledTimes(1);
    expect(deps.archive.listReports).toHaveBeenCalledWith(c, { limit: REPORT_PAGE_SIZE, before: undefined });
    expect(deps.archive.getReport).not.toHaveBeenCalled();
    expect(page.items.map((i) => i.snapshotDate)).toEqual([THIS_WEEK, "2026-06-29"]);
    expect(page.current?.dataVersion).toBe("this-week");
  });

  it("reports no current snapshot when this week is not archived yet", async () => {
    const deps = fakeDeps({ list: [{ weekStart: "2026-06-29", report: model() }] });
    const page = await loadReportsPage(ctx(), NOW, {}, deps);
    expect(page.current).toBeNull();
  });

  it("a paged view skips the chart and this week, and forwards the cursor", async () => {
    const c = ctx();
    const deps = fakeDeps({ nextBefore: "2026-05-04" });
    const page = await loadReportsPage(c, NOW, { before: "2026-06-01" }, deps);
    expect(deps.archive.listReports).toHaveBeenCalledWith(c, { limit: REPORT_PAGE_SIZE, before: "2026-06-01" });
    expect(page.trend).toBeNull();
    expect(page.current).toBeNull();
    expect(page.nextBefore).toBe("2026-05-04");
  });

  const week = (weekStart: string, criticals: number, highs: number): ArchivedReport => ({
    weekStart,
    report: model({ stats: { ...model().stats, criticals, highs } }),
  });

  it("charts half a year and lists every report", async () => {
    const deps = fakeDeps({
      list: [week(THIS_WEEK, 0, 6), week("2026-06-29", 0, 10), week("2026-06-22", 1, 8), week("2025-12-29", 9, 9)],
    });
    const page = await loadReportsPage(ctx(), NOW, {}, deps);
    expect(page.trend?.weeks.map((w) => [w.week, w.counts?.total])).toEqual([
      ["2026-06-22", 9],
      ["2026-06-29", 10],
      [THIS_WEEK, 6],
    ]);
    expect(page.items).toHaveLength(4);
  });

  it("compares each report with the one before it, and the oldest with nothing", async () => {
    const deps = fakeDeps({ list: [week(THIS_WEEK, 0, 6), week("2026-06-29", 2, 8), week("2026-06-22", 2, 8)] });
    const page = await loadReportsPage(ctx(), NOW, {}, deps);
    expect(page.items.map((i) => i.change)).toEqual([-4, 0, null]);
  });

  it("lets a failed read through, because an empty list says there are no reports yet", async () => {
    const deps = fakeDeps();
    deps.archive.listReports.mockRejectedValue(new Error("AccessDenied"));
    await expect(loadReportsPage(ctx(), NOW, {}, deps)).rejects.toThrow("AccessDenied");
  });

  it("with no accountId is empty and reads nothing", async () => {
    const deps = fakeDeps();
    const page = await loadReportsPage(ctx({ accountId: null }), NOW, {}, deps);
    expect(page).toEqual({ items: [], nextBefore: null, trend: null, current: null });
    expect(deps.archive.listReports).not.toHaveBeenCalled();
  });
});

describe("loadReportForDate", () => {
  it("reads the CURRENT week from the archive like any other week", async () => {
    const deps = fakeDeps();
    const out = await loadReportForDate(ctx(), THIS_WEEK, deps);
    expect(out?.dataVersion).toBe("this-week");
    expect(deps.archive.getReport).toHaveBeenCalledWith(THIS_WEEK, expect.any(Object));
  });

  it("returns null for a current week that is not generated yet, instead of generating", async () => {
    const deps = fakeDeps({ list: [] });
    expect(await loadReportForDate(ctx(), THIS_WEEK, deps)).toBeNull();
  });

  it("reads a past week from the archive", async () => {
    const deps = fakeDeps();
    const out = await loadReportForDate(ctx(), "2026-06-29", deps);
    expect(out?.dataVersion).toBe("last-week");
  });
});
