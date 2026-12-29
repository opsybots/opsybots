// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import {
  GetObjectCommand,
  PutObjectCommand,
  ListObjectsV2Command,
} from "@aws-sdk/client-s3";
import { liveReportArchive, reportKey } from "./report-archive";
import type { AccountContext } from "./client";
import type { ReportModel } from "@/lib/brief-compose";

function model(over: Partial<ReportModel> = {}): ReportModel {
  return {
    generatedAt: "2026-07-06T00:00:00Z",
    dateLine: "Week of Jul 6",
    windowDays: 7,
    dataVersion: "dv1",
    modelId: "m",
    degraded: false,
    account: { label: "Acme", accountId: "acc-1" },
    posture: { status: "risk", headline: "x" } as ReportModel["posture"],
    stats: { criticals: 2, highs: 1, costUsd: 40, ranCount: 1, totalAgents: 1, actionableTotal: 3, runCostUsd: 0 },
    executive: { verdict: "Attention.", paragraphs: ["p"], complianceClause: null },
    technical: { paragraphs: ["t"] },
    priorities: [],
    pillars: [],
    pillarDetail: [],
    ...over,
  };
}

// A fake S3 client whose send() dispatches on the command type.
function ctxWith(send: (cmd: unknown) => Promise<unknown>): AccountContext {
  return {
    accountId: "acc-1",
    label: "Acme",
    region: "us-east-1",
    resourcePrefix: "x",
    bucket: "b",
    clients: { s3: { send: vi.fn(send) } },
  } as unknown as AccountContext;
}

describe("reportKey", () => {
  it("builds the account-partitioned week key", () => {
    expect(reportKey("acc-1", "2026-07-06")).toBe("_reports/account_id=acc-1/2026-07-06.json");
  });
});

describe("liveReportArchive.putReport / getReport round-trip", () => {
  it("writes the ReportModel and reads it back", async () => {
    let stored = "";
    const ctx = ctxWith(async (cmd) => {
      if (cmd instanceof PutObjectCommand) {
        stored = cmd.input.Body as string;
        return {};
      }
      if (cmd instanceof GetObjectCommand) {
        return { Body: { transformToString: async () => stored } };
      }
      throw new Error("unexpected command");
    });
    const m = model();
    await liveReportArchive.putReport("2026-07-06", m, ctx);
    const back = await liveReportArchive.getReport("2026-07-06", ctx);
    expect(back?.dataVersion).toBe("dv1");
    expect(back?.executive.verdict).toBe("Attention.");
  });

  it("returns null when the object is missing (NoSuchKey)", async () => {
    const ctx = ctxWith(async () => {
      throw Object.assign(new Error("nope"), { name: "NoSuchKey" });
    });
    expect(await liveReportArchive.getReport("2026-07-06", ctx)).toBeNull();
  });
});

describe("liveReportArchive.listReports", () => {
  it("lists most-recent-first, honors before + limit, fetches bodies", async () => {
    const weeks = ["2026-06-22", "2026-06-29", "2026-07-06"];
    const ctx = ctxWith(async (cmd) => {
      if (cmd instanceof ListObjectsV2Command) {
        return {
          Contents: weeks.map((w) => ({ Key: `_reports/account_id=acc-1/${w}.json` })),
          IsTruncated: false,
        };
      }
      if (cmd instanceof GetObjectCommand) {
        const w = (cmd.input.Key as string).match(/(\d{4}-\d{2}-\d{2})/)![1];
        return { Body: { transformToString: async () => JSON.stringify(model({ dataVersion: w })) } };
      }
      throw new Error("unexpected command");
    });
    const all = await liveReportArchive.listReports(ctx, { limit: 10 });
    expect(all.items.map((a) => a.weekStart)).toEqual(["2026-07-06", "2026-06-29", "2026-06-22"]);
    expect(all.nextBefore).toBeNull(); // 3 keys, limit 10: no older page

    const older = await liveReportArchive.listReports(ctx, { limit: 10, before: "2026-06-29" });
    expect(older.items.map((a) => a.weekStart)).toEqual(["2026-06-22"]);
    expect(older.nextBefore).toBeNull();

    const capped = await liveReportArchive.listReports(ctx, { limit: 1 });
    expect(capped.items.map((a) => a.weekStart)).toEqual(["2026-07-06"]);
    expect(capped.nextBefore).toBe("2026-07-06"); // 3 keys, limit 1: cursor is the oldest key shown
  });

  // Whoever administers the connected account can write to the bucket, so a name is not trusted.
  it("passes over a file whose name is not a week of ours", async () => {
    const names = ["2026-11-99", "2026-07-07", "2026-02-30", "2026-07-06"];
    const ctx = ctxWith(async (cmd) =>
      cmd instanceof ListObjectsV2Command
        ? { Contents: names.map((w) => ({ Key: `_reports/account_id=acc-1/${w}.json` })), IsTruncated: false }
        : { Body: { transformToString: async () => JSON.stringify(model({})) } },
    );
    const all = await liveReportArchive.listReports(ctx, { limit: 10 });
    expect(all.items.map((i) => i.weekStart)).toEqual(["2026-07-06"]);
  });

  it("keeps nextBefore set from the KEY list even when a body read fails", async () => {
    const weeks = ["2026-06-15", "2026-06-22", "2026-06-29", "2026-07-06"];
    const ctx = ctxWith(async (cmd) => {
      if (cmd instanceof ListObjectsV2Command) {
        return {
          Contents: weeks.map((w) => ({ Key: `_reports/account_id=acc-1/${w}.json` })),
          IsTruncated: false,
        };
      }
      if (cmd instanceof GetObjectCommand) {
        const w = (cmd.input.Key as string).match(/(\d{4}-\d{2}-\d{2})/)![1];
        if (w === "2026-06-22") throw Object.assign(new Error("boom"), { name: "AccessDenied" });
        return { Body: { transformToString: async () => JSON.stringify(model({ dataVersion: w })) } };
      }
      throw new Error("unexpected command");
    });
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    // limit 3: the page is the 3 newest keys [07-06, 06-29, 06-22]; a 4th key exists, so an older page remains.
    const res = await liveReportArchive.listReports(ctx, { limit: 3 });
    // 06-22's body failed, so it is absent from items, but the cursor is still derived from the KEY.
    expect(res.items.map((a) => a.weekStart)).toEqual(["2026-07-06", "2026-06-29"]);
    expect(res.nextBefore).toBe("2026-06-22");
    errSpy.mockRestore();
  });
});

describe("a stored report this dashboard did not write", () => {
  const ctxHolding = (body: unknown, extra: Record<string, unknown> = {}) =>
    ctxWith(async () => ({ Body: { transformToString: async () => (typeof body === "string" ? body : JSON.stringify(body)) }, ...extra }));

  it("reads as no report, so the week is composed again over it", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const forged = { ...model(), stats: { ...model().stats, criticals: "<b>9</b>" } };
    expect(await liveReportArchive.getReport("2026-07-06", ctxHolding(forged))).toBeNull();
    expect(await liveReportArchive.getReport("2026-07-06", ctxHolding("not json"))).toBeNull();
    // Named by account and week, never by what it held.
    expect(errSpy.mock.calls.flat().join(" ")).not.toContain("<b>");
    expect(errSpy).toHaveBeenCalledTimes(2);
    errSpy.mockRestore();
  });

  it("is refused by its size, before it is read into memory", async () => {
    const transformToString = vi.fn();
    const ctx = ctxWith(async () => ({ ContentLength: 150 * 1024 * 1024, Body: { transformToString } }));
    await expect(liveReportArchive.getReport("2026-07-06", ctx)).rejects.toMatchObject({ code: "ObjectTooLarge" });
    expect(transformToString).not.toHaveBeenCalled();
  });
});
