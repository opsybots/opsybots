// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, afterEach } from "vitest";
import { runBriefRegenerate, liveBriefRegenerateDeps, type BriefRegenerateDeps } from "./brief-regenerate";
import type { SweepRow } from "@/lib/tenancy/accounts-repo";
import type { EnsureResult } from "@/lib/brief-ensure";
import type { ReportModel } from "@/lib/brief-compose";
import type { ParsedBriefRequest } from "@/lib/brief-regen-request";

// Hoisted so the vi.mock factories below, which run before the rest of this file, can reference
// these spies. Only liveBriefRegenerateDeps().ensure reaches these three modules (all imported
// statically by brief-regenerate.ts); every other test here builds its own BriefRegenerateDeps by
// hand and never touches them.
const { ensureReportWithOutcomeMock, contextForAccountMock, viewSourcesForMock } = vi.hoisted(() => ({
  ensureReportWithOutcomeMock: vi.fn(async (..._args: unknown[]) => ({ outcome: "regenerated", model: {} }) as unknown),
  contextForAccountMock: vi.fn((account: unknown) => ({ accountId: (account as { accountId: string }).accountId })),
  viewSourcesForMock: vi.fn((ctx: unknown) => ({ ctx, headers: vi.fn(), full: vi.fn() })),
}));

vi.mock("@/lib/brief-ensure", () => ({ ensureReportWithOutcome: ensureReportWithOutcomeMock }));
vi.mock("@/lib/multiaccount/context", () => ({ contextForAccount: contextForAccountMock }));
vi.mock("@/lib/view-sources", () => ({ viewSourcesFor: viewSourcesForMock }));

afterEach(() => vi.restoreAllMocks());

const TENANT = "5f0c2b1e-7a41-4c3b-9d0e-1f2a3b4c5d6e";
const LEASE = "0b6f9c1d-2e3a-4b5c-8d7e-6f5a4b3c2d1e";
const ACCOUNT = "111122223333";
const KEY = `brief-regen:${TENANT}:${ACCOUNT}`;
const VALID: ParsedBriefRequest = { ok: true, request: { tenantId: TENANT, accountId: ACCOUNT, lease: LEASE } };

const ROW: SweepRow = {
  id: "row-1",
  tenantId: TENANT,
  accountId: ACCOUNT,
  label: "Prod",
  status: "active",
  roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
  externalId: "x",
  region: "us-east-1",
  bucket: null,
  resourcePrefix: "opsybots",
};

function result(outcome: EnsureResult["outcome"], over: Partial<EnsureResult> = {}): EnsureResult {
  return { outcome, model: { degraded: outcome === "degraded" } as unknown as ReportModel, persisted: true, ...over };
}

function deps(over: Partial<BriefRegenerateDeps> = {}): BriefRegenerateDeps {
  return {
    getAccount: vi.fn(async () => ROW),
    ensure: vi.fn(async () => result("regenerated")),
    releaseLease: vi.fn(async () => {}),
    startSaveBackoff: vi.fn(async () => {}),
    clearSaveBackoff: vi.fn(async () => {}),
    closePool: vi.fn(async () => {}),
    watchdogMs: 60_000,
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

/** A filter on jobs_pass_complete counts finished passes, and one on jobs_pass_failure counts passes
 *  that died as a whole. The brief path must never emit either, on any exit (spec 4.3). */
function expectNoPassMarkers(markers: Array<Record<string, unknown>>) {
  expect(markers.map((m) => m.opsEvent)).not.toContain("jobs_pass_complete");
  expect(markers.map((m) => m.opsEvent)).not.toContain("jobs_pass_failure");
}

describe("runBriefRegenerate", () => {
  it("regenerates, marks completion, releases exactly this lease, and closes the pool", async () => {
    const read = captureMarkers();
    const d = deps();
    const out = await runBriefRegenerate(VALID, d);
    expect(out.outcome).toBe("regenerated");
    expect(d.ensure).toHaveBeenCalledWith(ROW);
    expect(d.releaseLease).toHaveBeenCalledWith(KEY, LEASE);
    expect(d.closePool).toHaveBeenCalledOnce();
    const markers = read();
    expect(markers).toHaveLength(1);
    expect(markers[0]).toMatchObject({ opsEvent: "brief_regenerate_complete", accountId: ACCOUNT, outcome: "regenerated" });
    expect(typeof markers[0]!.durationMs).toBe("number");
    expectNoPassMarkers(markers);
  });

  it("maps a cached serve to already_current (the prewarm got there first)", async () => {
    const read = captureMarkers();
    const out = await runBriefRegenerate(VALID, deps({ ensure: vi.fn(async () => result("cached")) }));
    expect(out.outcome).toBe("already_current");
    expect(read()[0]).toMatchObject({ outcome: "already_current" });
  });

  it("passes a degraded outcome through", async () => {
    captureMarkers();
    const out = await runBriefRegenerate(VALID, deps({ ensure: vi.fn(async () => result("degraded")) }));
    expect(out.outcome).toBe("degraded");
  });

  it("refuses a malformed request without touching the database or any lease", async () => {
    const read = captureMarkers();
    const d = deps();
    const out = await runBriefRegenerate({ ok: false, reason: "bad_lease" }, d);
    expect(out).toMatchObject({ outcome: "refused", reason: "bad_lease" });
    expect(d.getAccount).not.toHaveBeenCalled();
    expect(d.releaseLease).not.toHaveBeenCalled();
    const markers = read();
    expect(markers[0]).toMatchObject({ opsEvent: "brief_regenerate_complete", outcome: "refused", reason: "bad_lease" });
    expectNoPassMarkers(markers);
  });

  it("refuses a missing or non-active account without generating, and still releases the lease", async () => {
    captureMarkers();
    for (const getAccount of [vi.fn(async () => null), vi.fn(async () => ({ ...ROW, status: "pending" as const }))]) {
      const d = deps({ getAccount });
      const out = await runBriefRegenerate(VALID, d);
      expect(out).toMatchObject({ outcome: "refused", reason: "account_inactive" });
      expect(d.ensure).not.toHaveBeenCalled();
      expect(d.releaseLease).toHaveBeenCalledWith(KEY, LEASE);
    }
  });

  it("NEVER throws: a throwing dependency becomes brief_regenerate_failed with the error name only", async () => {
    const read = captureMarkers();
    const boom = new Error("AccessDenied on arn:aws:s3:::customer-bucket");
    boom.name = "AwsAccessError";
    const d = deps({ ensure: vi.fn(async () => { throw boom; }) });
    const out = await runBriefRegenerate(VALID, d);
    expect(out).toMatchObject({ outcome: "failed", reason: "threw" });
    const markers = read();
    expect(markers[0]).toMatchObject({ opsEvent: "brief_regenerate_failed", accountId: ACCOUNT, reason: "threw", error: "AwsAccessError" });
    expect(JSON.stringify(markers)).not.toContain("customer-bucket");
    expect(d.releaseLease).toHaveBeenCalledWith(KEY, LEASE);
    expect(d.closePool).toHaveBeenCalledOnce();
    expectNoPassMarkers(markers);
  });

  it("reports a brief that could not be saved as brief_regenerate_failed (write_failed), not regenerated, and starts the save backoff (#657)", async () => {
    const read = captureMarkers();
    const d = deps({
      ensure: vi.fn(async () => result("regenerated", { persisted: false, writeErrorName: "AccessDenied" })),
    });
    const out = await runBriefRegenerate(VALID, d);
    expect(out).toMatchObject({ outcome: "failed", reason: "write_failed" });
    const markers = read();
    expect(markers).toHaveLength(1);
    expect(markers[0]).toMatchObject({
      opsEvent: "brief_regenerate_failed",
      accountId: ACCOUNT,
      reason: "write_failed",
      error: "AccessDenied",
    });
    expect(d.startSaveBackoff).toHaveBeenCalledWith(TENANT, ACCOUNT);
    expect(d.clearSaveBackoff).not.toHaveBeenCalled();
    expect(d.releaseLease).toHaveBeenCalledWith(KEY, LEASE);
    expect(d.closePool).toHaveBeenCalledOnce();
    expectNoPassMarkers(markers);
  });

  it("clears the save backoff once a brief is saved, so the Reports strip stops reporting the failure (#657)", async () => {
    captureMarkers();
    const d = deps();
    const out = await runBriefRegenerate(VALID, d);
    expect(out.outcome).toBe("regenerated");
    expect(d.clearSaveBackoff).toHaveBeenCalledWith(TENANT, ACCOUNT);
    expect(d.startSaveBackoff).not.toHaveBeenCalled();
  });

  it("a failed backoff write never masks the outcome, and never throws (#657)", async () => {
    captureMarkers();
    const failedSave = await runBriefRegenerate(
      VALID,
      deps({
        ensure: vi.fn(async () => result("regenerated", { persisted: false, writeErrorName: "AccessDenied" })),
        startSaveBackoff: vi.fn(async () => { throw new Error("db gone"); }),
      }),
    );
    expect(failedSave).toMatchObject({ outcome: "failed", reason: "write_failed" });
    const saved = await runBriefRegenerate(
      VALID,
      deps({ clearSaveBackoff: vi.fn(async () => { throw new Error("db gone"); }) }),
    );
    expect(saved.outcome).toBe("regenerated");
  });

  it("fires the watchdog on an ensure that never settles, and returns", async () => {
    const read = captureMarkers();
    const d = deps({ ensure: () => new Promise<never>(() => {}), watchdogMs: 5 });
    const out = await runBriefRegenerate(VALID, d);
    expect(out).toMatchObject({ outcome: "failed", reason: "watchdog" });
    expect(read()[0]).toMatchObject({ opsEvent: "brief_regenerate_failed", reason: "watchdog" });
    expect(d.releaseLease).toHaveBeenCalledWith(KEY, LEASE);
  });

  it("a failed lease release or pool close does not mask the outcome", async () => {
    captureMarkers();
    const d = deps({
      releaseLease: vi.fn(async () => { throw new Error("db gone"); }),
      closePool: vi.fn(async () => { throw new Error("db gone"); }),
    });
    const out = await runBriefRegenerate(VALID, d);
    expect(out.outcome).toBe("regenerated");
  });
});

describe("liveBriefRegenerateDeps().ensure", () => {
  it("calls ensureReportWithOutcome with { refreshStale: true, ignoreDegradedBackoff: true } (spec D3): dropping ignoreDegradedBackoff would let a Retry-now inside the backoff window silently serve the cached degraded report", async () => {
    ensureReportWithOutcomeMock.mockResolvedValueOnce({ outcome: "regenerated", model: {} } as unknown as EnsureResult);
    await liveBriefRegenerateDeps().ensure(ROW);
    expect(ensureReportWithOutcomeMock).toHaveBeenCalledTimes(1);
    const call = ensureReportWithOutcomeMock.mock.calls[0]!;
    expect(call[5]).toEqual({ refreshStale: true, ignoreDegradedBackoff: true });
  });
});
