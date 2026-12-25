// SPDX-License-Identifier: Apache-2.0
import { beforeEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { AccountContext } from "@/lib/aws/client";
import type { ReportModel } from "@/lib/brief-compose";

const { loadShell, loadReportForDate } = vi.hoisted(() => ({
  loadShell: vi.fn(),
  loadReportForDate: vi.fn(),
}));
vi.mock("@/lib/load-views", () => ({ loadShell }));
vi.mock("@/lib/report-history", () => ({ loadReportForDate }));
vi.mock("@/lib/view-sources", () => ({ viewSourcesFor: () => ({}) }));
// It reaches the tenancy database, and renders only for the current week, which no test here opens.
vi.mock("@/components/report-status-section", () => ({ ReportStatusSection: () => null }));

import ReportDatePage from "./page";

const WEEK = "2026-06-15";

function stored(label: string): ReportModel {
  return {
    generatedAt: `${WEEK}T13:00:00Z`,
    dateLine: "Week of June 15",
    windowDays: 7,
    dataVersion: "v1",
    modelId: "m",
    degraded: false,
    account: { label, accountId: null },
    posture: { status: "healthy", totalCritical: 0, headline: "Steady", allAgentsRan: true },
    stats: { criticals: 0, highs: 0, costUsd: null, ranCount: 1, totalAgents: 1, actionableTotal: 0, runCostUsd: 0 },
    executive: { verdict: "Steady.", paragraphs: [], complianceClause: null },
    technical: { paragraphs: [] },
    priorities: [],
    pillars: [],
    pillarDetail: [],
  };
}

async function render(ctx: Pick<AccountContext, "accountId" | "label">): Promise<string> {
  loadShell.mockResolvedValue({
    ctx: { region: "us-east-1", ...ctx },
    tenantId: "t1",
    now: new Date("2026-06-24T12:00:00Z"), // the week after, so this report is a past one
  });
  return renderToStaticMarkup(await ReportDatePage({ params: Promise.resolve({ date: WEEK }) }));
}

beforeEach(() => {
  loadShell.mockReset();
  loadReportForDate.mockReset();
});

describe("the account a report page names", () => {
  it("is the connected account by its current label and ID, whatever label was stored", async () => {
    loadReportForDate.mockResolvedValue(stored("111122223333"));
    const html = await render({ accountId: "111122223333", label: "Acme Retail" });
    expect(html).toContain("Acme Retail (111122223333) · Generated");
  });

  it("is the stored label when no account is connected", async () => {
    loadReportForDate.mockResolvedValue(stored("Stored name"));
    const html = await render({ accountId: null, label: "Context label" });
    expect(html).toContain("Stored name · Generated");
    expect(html).not.toContain("Context label");
  });
});
