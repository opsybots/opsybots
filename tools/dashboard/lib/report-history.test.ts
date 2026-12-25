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
  it("lists the archive ONCE and derives the list, the trends and this week's snapshot from it", async () => {
    const c = ctx();
    const deps = fakeDeps();
    const page = await loadReportsPage(c, NOW, {}, deps);
    // The double read is gone (spec 4.1, D5): one listing serves all three.
    expect(deps.archive.listReports).toHaveBeenCalledTimes(1);
    expect(deps.archive.listReports).toHaveBeenCalledWith(c, { limit: REPORT_PAGE_SIZE, before: undefined });
    expect(deps.archive.getReport).not.toHaveBeenCalled();
    expect(page.items.map((i) => i.snapshotDate)).toEqual([THIS_WEEK, "2026-06-29"]);
    expect(page.current?.dataVersion).toBe("this-week");
    expect(page.trends?.map((t) => t.date)).toEqual(["2026-06-29", THIS_WEEK]); // oldest first
  });

  it("reports no current snapshot when this week is not archived yet", async () => {
    const deps = fakeDeps({ list: [{ weekStart: "2026-06-29", report: model() }] });
    const page = await loadReportsPage(ctx(), NOW, {}, deps);
    expect(page.current).toBeNull();
  });

  it("a paged view skips the trends and this week, and forwards the cursor", async () => {
    const c = ctx();
    const deps = fakeDeps({ nextBefore: "2026-05-04" });
    const page = await loadReportsPage(c, NOW, { before: "2026-06-01" }, deps);
    expect(deps.archive.listReports).toHaveBeenCalledWith(c, { limit: REPORT_PAGE_SIZE, before: "2026-06-01" });
    expect(page.trends).toBeNull();
    expect(page.current).toBeNull();
    expect(page.nextBefore).toBe("2026-05-04");
  });

  it("keeps trends inside TREND_WINDOW_DAYS and carries pillar data", async () => {
    const deps = fakeDeps({
      list: [
        { weekStart: THIS_WEEK, report: model() },
        { weekStart: "2026-06-29", report: model() },
        { weekStart: "2026-05-04", report: model() }, // older than 30 days before NOW
      ],
    });
    const page = await loadReportsPage(ctx(), NOW, {}, deps);
    expect(page.trends?.map((t) => t.date)).toEqual(["2026-06-29", THIS_WEEK]);
    expect(page.trends?.[0]!.pillars).toEqual([{ pillarId: "cost", crit: 1, high: 0 }]);
    expect(page.items).toHaveLength(3); // the list itself is not windowed
  });

  it("with no accountId is empty and reads nothing", async () => {
    const deps = fakeDeps();
    const page = await loadReportsPage(ctx({ accountId: null }), NOW, {}, deps);
    expect(page).toEqual({ items: [], nextBefore: null, trends: [], current: null });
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
