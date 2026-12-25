// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import type { AccountContext } from "@/lib/aws/client";
import type { ReportModel } from "@/lib/brief-compose";

const getSweepRow = vi.fn();
const contextForAccount = vi.fn();
const getReport = vi.fn();

vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ getSweepRow }),
}));
vi.mock("@/lib/multiaccount/context", () => ({
  contextForAccount: (a: unknown) => contextForAccount(a),
}));
vi.mock("@/lib/aws/report-archive", () => ({
  liveReportArchive: { getReport: (w: string, c: AccountContext) => getReport(w, c) },
}));

import { loadReportContext, liveGetWeekSnapshot } from "./report-source";

beforeEach(() => {
  getSweepRow.mockReset();
  contextForAccount.mockReset();
  getReport.mockReset();
});

describe("loadReportContext", () => {
  it("returns null when the account is not found", async () => {
    getSweepRow.mockResolvedValue(null);
    expect(await loadReportContext("t", "acct")).toBeNull();
    expect(contextForAccount).not.toHaveBeenCalled();
  });

  it("builds a context from the sweep row", async () => {
    getSweepRow.mockResolvedValue({
      tenantId: "t", accountId: "acct", roleArn: "arn:role", externalId: "eid",
      region: "us-east-1", bucket: "b", resourcePrefix: "x",
    });
    const ctx = { accountId: "acct" } as AccountContext;
    contextForAccount.mockReturnValue(ctx);
    expect(await loadReportContext("t", "acct")).toBe(ctx);
    expect(contextForAccount).toHaveBeenCalledWith(
      expect.objectContaining({ accountId: "acct", roleArn: "arn:role", externalId: "eid" }),
    );
  });
});

describe("liveGetWeekSnapshot", () => {
  it("returns null when there is no context", async () => {
    getSweepRow.mockResolvedValue(null);
    expect(await liveGetWeekSnapshot("t", "acct", "2026-07-06")).toBeNull();
    expect(getReport).not.toHaveBeenCalled();
  });

  it("reads the report from the archive for the resolved context", async () => {
    getSweepRow.mockResolvedValue({
      tenantId: "t", accountId: "acct", roleArn: "arn:role", externalId: "eid",
      region: "us-east-1", bucket: "b", resourcePrefix: "x",
    });
    const ctx = { accountId: "acct" } as AccountContext;
    contextForAccount.mockReturnValue(ctx);
    const report = { dataVersion: "dv" } as ReportModel;
    getReport.mockResolvedValue(report);
    expect(await liveGetWeekSnapshot("t", "acct", "2026-07-06")).toBe(report);
    expect(getReport).toHaveBeenCalledWith("2026-07-06", ctx);
  });
});
