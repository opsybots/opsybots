// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { prewarmAccount, prewarmReports, shouldRefreshStale, type PrewarmAccountDeps } from "./brief-prewarm";
import { PREWARM_SETTLE_MS, type EnsureResult } from "./brief-ensure";
import type { ReportModel } from "./brief-compose";
import type { SweepRow } from "./tenancy/accounts-repo";

const rows = [
  { tenantId: "t", accountId: "a1", status: "active" } as SweepRow,
  { tenantId: "t", accountId: "a2", status: "active" } as SweepRow,
];

/** No stop inside the test: every row is reached. */
const NO_STOP = { stopAt: Number.POSITIVE_INFINITY };

describe("prewarmReports", () => {
  it("ensures a report for each active row", async () => {
    const ensureFor = vi.fn(async () => {});
    const out = await prewarmReports({ list: async () => rows, ensureFor }, NO_STOP);
    expect(out).toEqual({ warmed: 2, deferred: 0, deadlineHit: false });
    expect(ensureFor).toHaveBeenCalledTimes(2);
  });

  it("does not abort the whole pass when one row throws", async () => {
    const ensureFor = vi.fn().mockRejectedValueOnce(new Error("boom")).mockResolvedValueOnce(undefined);
    const out = await prewarmReports({ list: async () => rows, ensureFor }, NO_STOP);
    expect(out.warmed).toBe(1);
  });

  describe("the stop time", () => {
    const three = [...rows, { tenantId: "t", accountId: "a3", status: "active" } as SweepRow];

    it("starts no new account once the stop time has passed, and counts what it deferred", async () => {
      // Each brief takes 100 ms on this clock and the stop is 150 ms in: the first two start
      // (at 0 and 100), the third would start at 200 and is left for the next pass.
      let clock = 1_000;
      const ensureFor = vi.fn(async (_row: SweepRow) => {
        clock += 100;
      });
      const out = await prewarmReports(
        { list: async () => three, ensureFor },
        { stopAt: 1_150, now: () => clock },
      );
      expect(ensureFor.mock.calls.map(([row]) => row.accountId)).toEqual(["a1", "a2"]);
      expect(out).toEqual({ warmed: 2, deferred: 1, deadlineHit: true });
    });

    it("lets a brief already started finish, so a pass overshoots by at most one account", async () => {
      // Checked BEFORE each account, never during one: abandoning a brief halfway would throw
      // away the Bedrock call it already paid for, and the next pass would pay for it again.
      let clock = 0;
      const ensureFor = vi.fn(async () => {
        clock += 1_000;
      });
      const out = await prewarmReports(
        { list: async () => three, ensureFor },
        { stopAt: 1, now: () => clock },
      );
      expect(ensureFor).toHaveBeenCalledTimes(1);
      expect(clock).toBe(1_000);
      expect(out).toEqual({ warmed: 1, deferred: 2, deadlineHit: true });
    });

    it("starts nothing when the pass reaches the prewarm after its stop time", async () => {
      const ensureFor = vi.fn(async () => {});
      const out = await prewarmReports(
        { list: async () => three, ensureFor },
        { stopAt: 500, now: () => 500 },
      );
      expect(ensureFor).not.toHaveBeenCalled();
      expect(out).toEqual({ warmed: 0, deferred: 3, deadlineHit: true });
    });

    it("counts a deferred account only when it is active", async () => {
      const mixed = [
        ...rows,
        { tenantId: "t", accountId: "p1", status: "pending" } as SweepRow,
      ];
      const out = await prewarmReports(
        { list: async () => mixed, ensureFor: vi.fn(async () => {}) },
        { stopAt: 0, now: () => 0 },
      );
      expect(out.deferred).toBe(2);
    });

    it("counts a failed account as started, so a row that throws still spends the time", async () => {
      let clock = 0;
      const ensureFor = vi.fn(async () => {
        clock += 100;
        throw new Error("boom");
      });
      const out = await prewarmReports(
        { list: async () => three, ensureFor },
        { stopAt: 150, now: () => clock },
      );
      expect(ensureFor).toHaveBeenCalledTimes(2);
      expect(out).toEqual({ warmed: 0, deferred: 1, deadlineHit: true });
    });
  });
});

describe("shouldRefreshStale", () => {
  const weekStartedAt = Date.parse("2026-08-17T00:00:00Z");

  it("stops once the week's brief has been delivered on any channel", () => {
    // Delivery is the whole point of the prewarm. After it, further regeneration is read by
    // nobody: a /reports visitor refreshes on demand, and the Overview renders same-week prose.
    expect(
      shouldRefreshStale({ delivered: true, weekStartedAt, now: weekStartedAt + 60_000 }),
    ).toBe(false);
  });

  it("keeps refreshing before delivery, so the DELIVERED brief reflects the week's scans", () => {
    expect(
      shouldRefreshStale({ delivered: false, weekStartedAt, now: weekStartedAt + 60_000 }),
    ).toBe(true);
  });

  it("settles an undeliverable account instead of refreshing it forever", () => {
    // A tenant with no email subscriber and no Slack channel records nothing in
    // report_deliveries, so `delivered` never turns true and the ledger alone would leave it
    // regenerating on every agent run for the life of the week.
    expect(
      shouldRefreshStale({
        delivered: false,
        weekStartedAt,
        now: weekStartedAt + PREWARM_SETTLE_MS + 1,
      }),
    ).toBe(false);
  });

  it("holds the settle window open across the week's scheduled scans", () => {
    // Monday's weekly agents land at 13:00 and 15:00 UTC. Settling before those would freeze a
    // brief composed from the PREVIOUS week's final state.
    const mondayScansDone = weekStartedAt + 15 * 60 * 60 * 1000;
    expect(shouldRefreshStale({ delivered: false, weekStartedAt, now: mondayScansDone })).toBe(true);
  });
});

describe("prewarmAccount: a brief that could not be saved (#657)", () => {
  const ROW = { tenantId: "t", accountId: "111122223333", status: "active" } as SweepRow;

  function ensured(over: Partial<EnsureResult> = {}): EnsureResult {
    return { outcome: "regenerated", model: { degraded: false } as unknown as ReportModel, persisted: true, ...over };
  }

  function deps(over: Partial<PrewarmAccountDeps> = {}): PrewarmAccountDeps {
    return {
      saveBackoffActive: vi.fn(async () => false),
      ensure: vi.fn(async () => ensured()),
      startSaveBackoff: vi.fn(async () => {}),
      ...over,
    };
  }

  function captureMarkers(): () => Array<Record<string, unknown>> {
    const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    return () =>
      spy.mock.calls
        .map((c) => String(c[0]).replace(/\n$/, ""))
        .filter((l) => l.startsWith("{"))
        .map((l) => JSON.parse(l) as Record<string, unknown>);
  }

  it("skips an account inside its save backoff, without generating", async () => {
    // The whole point: before this, an account whose saves kept failing was regenerated, and
    // paid for in Bedrock, on every 10-minute pass.
    const d = deps({ saveBackoffActive: vi.fn(async () => true) });
    await prewarmAccount(ROW, d);
    expect(d.ensure).not.toHaveBeenCalled();
  });

  it("starts the backoff and emits brief_archive_write_failed when a generated brief could not be saved", async () => {
    const read = captureMarkers();
    const d = deps({ ensure: vi.fn(async () => ensured({ persisted: false, writeErrorName: "AccessDenied" })) });
    await prewarmAccount(ROW, d);
    expect(d.startSaveBackoff).toHaveBeenCalledWith(ROW);
    const markers = read();
    expect(markers).toHaveLength(1);
    expect(markers[0]).toMatchObject({
      opsEvent: "brief_archive_write_failed",
      accountId: "111122223333",
      error: "AccessDenied",
    });
    vi.restoreAllMocks();
  });

  it("starts no backoff and emits nothing when the brief was saved", async () => {
    const read = captureMarkers();
    const d = deps();
    await prewarmAccount(ROW, d);
    expect(d.ensure).toHaveBeenCalledOnce();
    expect(d.startSaveBackoff).not.toHaveBeenCalled();
    expect(read()).toHaveLength(0);
    vi.restoreAllMocks();
  });

  it("skips when the backoff cannot be read, failing toward not spending", async () => {
    // The same direction as the delivery-ledger read: a database blip costing one skipped pass
    // is recoverable, a blip that restarts the regeneration loop is the expensive mistake.
    vi.spyOn(console, "error").mockImplementation(() => {});
    const d = deps({ saveBackoffActive: vi.fn(async () => { throw new Error("db blip"); }) });
    await prewarmAccount(ROW, d);
    expect(d.ensure).not.toHaveBeenCalled();
    vi.restoreAllMocks();
  });

  it("does not throw when the backoff cannot be started", async () => {
    captureMarkers();
    const d = deps({
      ensure: vi.fn(async () => ensured({ persisted: false, writeErrorName: "AccessDenied" })),
      startSaveBackoff: vi.fn(async () => { throw new Error("db blip"); }),
    });
    await expect(prewarmAccount(ROW, d)).resolves.toBeUndefined();
    vi.restoreAllMocks();
  });
});
