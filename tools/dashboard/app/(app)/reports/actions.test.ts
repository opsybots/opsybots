// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { Forbidden } from "@/lib/auth/errors";
import { briefRequestPayload, parseBriefRequest } from "@/lib/brief-regen-request";

const TENANT = "5f0c2b1e-7a41-4c3b-9d0e-1f2a3b4c5d6e";
const ACCOUNT = "111122223333";
const LEASE = "0b6f9c1d-2e3a-4b5c-8d7e-6f5a4b3c2d1e";
const KEY = `brief-regen:${TENANT}:${ACCOUNT}`;
const SCOPE = { kind: "all" };

const auditedGate = vi.fn();
const recordFor = vi.fn(async (..._args: unknown[]) => undefined);
const requireRole = vi.fn(async () => undefined);
const getForTenant = vi.fn(async (..._args: unknown[]) => ({ accountId: ACCOUNT, label: "Prod" }) as unknown);
const headers = vi.fn(async () => []);
const getReport = vi.fn(async (..._args: unknown[]) => ({ generatedAt: "2026-09-22T09:12:00Z" }) as unknown);
const currentWeekStatus = vi.fn((..._args: unknown[]) => ({ kind: "stale", generatedAt: "2026-09-22T09:12:00Z", newerAgents: [] }) as unknown);
const claimLease = vi.fn(async (..._args: unknown[]) => LEASE as string | null);
const releaseLease = vi.fn(async (..._args: unknown[]) => undefined);
// True: the jobs Lambda's run still holds the lease, so it is not over (#656).
const leaseHeld = vi.fn(async (..._args: unknown[]) => true);
const invokeJobsAsync = vi.fn(async (..._args: unknown[]) => undefined);
const jobsFunctionName = vi.fn(() => "opsybots-dashboard-jobs" as string | null);
const DB = { db: true };

vi.mock("@/lib/auth/rbac", () => ({ requireRole }));
vi.mock("@/lib/entitlement/guard", () => ({ requireTenantAccess: vi.fn(async () => undefined) }));
vi.mock("@/lib/audit/gate", () => ({
  auditedGate,
  recordFor,
  auditBestEffort: async (_action: string, write: () => Promise<void>) => {
    try {
      await write();
    } catch {
      /* mirrors the real helper: swallow */
    }
  },
}));
vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: async () => ({ tenantId: TENANT, userId: "u-1", role: "editor", scope: SCOPE }),
}));
vi.mock("@/lib/tenancy/accounts-repo", () => ({ getAccountsRepo: () => ({ getForTenant }) }));
vi.mock("@/lib/multiaccount/context", () => ({ contextForAccount: () => ({ accountId: ACCOUNT }) }));
vi.mock("@/lib/view-sources", () => ({ viewSourcesFor: () => ({ headers }) }));
vi.mock("@/lib/aws/report-archive", () => ({ liveReportArchive: { getReport } }));
vi.mock("@/lib/report-status", async (orig) => ({
  ...(await orig<typeof import("@/lib/report-status")>()),
  currentWeekStatus,
}));
vi.mock("@/lib/tenancy/db", () => ({ getDb: () => DB }));
vi.mock("@/lib/tenancy/job-lock", () => ({ claimLease, releaseLease, leaseHeld, JOB_LEASE_TTL_MS: 840_000 }));
vi.mock("@/lib/aws/jobs-invoke", () => ({ invokeJobsAsync, jobsFunctionName }));

beforeEach(() => {
  vi.clearAllMocks();
  auditedGate.mockResolvedValue({
    ok: true,
    ctx: { tenantId: TENANT, userId: "u-1", email: "a@example.com", role: "editor", scope: SCOPE },
  });
});

describe("requestReportRegenerate", () => {
  it("refuses a viewer before touching anything", async () => {
    auditedGate.mockResolvedValueOnce({ ok: false });
    const { requestReportRegenerate } = await import("./actions");
    expect(await requestReportRegenerate(ACCOUNT)).toEqual({ ok: false, message: "Editors only." });
    expect(claimLease).not.toHaveBeenCalled();
    expect(invokeJobsAsync).not.toHaveBeenCalled();
  });

  it("refuses when the jobs function is not configured (local dev)", async () => {
    jobsFunctionName.mockReturnValueOnce(null);
    const { requestReportRegenerate } = await import("./actions");
    const r = await requestReportRegenerate(ACCOUNT);
    expect(r.ok).toBe(false);
    expect(claimLease).not.toHaveBeenCalled();
  });

  it("scopes the account lookup to the member's scope, and refuses an account it cannot see", async () => {
    getForTenant.mockResolvedValueOnce(null);
    const { requestReportRegenerate } = await import("./actions");
    expect(await requestReportRegenerate(ACCOUNT)).toEqual({ ok: false, message: "Account is not active." });
    expect(getForTenant).toHaveBeenCalledWith(TENANT, ACCOUNT, SCOPE);
    expect(claimLease).not.toHaveBeenCalled();
  });

  it("refuses an up-to-date report without spending (spec D1)", async () => {
    currentWeekStatus.mockReturnValueOnce({ kind: "current", generatedAt: "2026-09-22T09:12:00Z" });
    const { requestReportRegenerate } = await import("./actions");
    expect(await requestReportRegenerate(ACCOUNT)).toEqual({ ok: false, message: "Already up to date." });
    expect(claimLease).not.toHaveBeenCalled();
    expect(invokeJobsAsync).not.toHaveBeenCalled();
  });

  it("claims the lease, invokes with exactly the verified ids plus the token, and audits", async () => {
    const { requestReportRegenerate } = await import("./actions");
    const r = await requestReportRegenerate(ACCOUNT);
    expect(r).toEqual({ ok: true, baseline: "2026-09-22T09:12:00Z", alreadyRunning: false });
    expect(claimLease).toHaveBeenCalledWith(DB, KEY, 840_000);
    const payload = briefRequestPayload({ tenantId: TENANT, accountId: ACCOUNT, lease: LEASE });
    expect(invokeJobsAsync).toHaveBeenCalledWith("opsybots-dashboard-jobs", payload);
    // The handler must accept what the action sends.
    expect(parseBriefRequest(payload)).toMatchObject({ ok: true });
    const call = recordFor.mock.calls[0]!;
    expect(call[1]).toBe("report.regenerate_requested");
    expect(call[2]).toBe("success");
    expect(call[3]).toEqual({ type: "connected_account", id: ACCOUNT, label: "Prod" });
  });

  it("uses a null baseline when there is no report yet", async () => {
    getReport.mockResolvedValueOnce(null);
    currentWeekStatus.mockReturnValueOnce({ kind: "missing" });
    const { requestReportRegenerate } = await import("./actions");
    expect(await requestReportRegenerate(ACCOUNT)).toEqual({ ok: true, baseline: null, alreadyRunning: false });
  });

  it("joins a regeneration already in flight instead of spending again", async () => {
    claimLease.mockResolvedValueOnce(null);
    const { requestReportRegenerate } = await import("./actions");
    expect(await requestReportRegenerate(ACCOUNT)).toEqual({
      ok: true,
      baseline: "2026-09-22T09:12:00Z",
      alreadyRunning: true,
    });
    expect(invokeJobsAsync).not.toHaveBeenCalled();
    expect(recordFor).not.toHaveBeenCalled();
  });

  it("releases the lease when the invoke fails, so a retry is not blocked for 14 minutes", async () => {
    invokeJobsAsync.mockRejectedValueOnce(new Error("AccessDeniedException"));
    const { requestReportRegenerate } = await import("./actions");
    const r = await requestReportRegenerate(ACCOUNT);
    expect(r.ok).toBe(false);
    expect(releaseLease).toHaveBeenCalledWith(DB, KEY, LEASE);
    expect(recordFor).not.toHaveBeenCalled();
  });

  it("refuses without claiming when the account's scan data cannot be read", async () => {
    headers.mockRejectedValueOnce(new Error("AwsAccessError"));
    const { requestReportRegenerate } = await import("./actions");
    const r = await requestReportRegenerate(ACCOUNT);
    expect(r.ok).toBe(false);
    expect(claimLease).not.toHaveBeenCalled();
  });

  it("refuses, rather than treating it as missing, when the snapshot read itself fails (a real AWS error, not a missing object)", async () => {
    // getReport already returns null for a missing report; a REJECTION here is something else
    // (AccessDenied, throttling), and swallowing it into null used to spend a regeneration
    // against a null baseline. It must fall into the same failure message as a header-tier
    // failure, and must not claim a lease or invoke.
    getReport.mockRejectedValueOnce(new Error("AccessDeniedException"));
    const { requestReportRegenerate } = await import("./actions");
    const r = await requestReportRegenerate(ACCOUNT);
    expect(r).toEqual({ ok: false, message: "Couldn't read this account's scan data. Try again shortly." });
    expect(claimLease).not.toHaveBeenCalled();
    expect(invokeJobsAsync).not.toHaveBeenCalled();
  });
});

describe("pollReportRegenerate", () => {
  it("answers not-done to a non-editor rather than throwing", async () => {
    requireRole.mockRejectedValueOnce(new Forbidden());
    const { pollReportRegenerate } = await import("./actions");
    expect(await pollReportRegenerate(ACCOUNT, null)).toEqual({ done: false, finished: false });
  });

  it("is done only once this week's snapshot differs from the baseline", async () => {
    const { pollReportRegenerate } = await import("./actions");
    getReport.mockResolvedValueOnce({ generatedAt: "2026-09-22T09:12:00Z" });
    expect(await pollReportRegenerate(ACCOUNT, "2026-09-22T09:12:00Z")).toEqual({ done: false, finished: false });
    getReport.mockResolvedValueOnce({ generatedAt: "2026-09-23T10:00:00Z" });
    expect(await pollReportRegenerate(ACCOUNT, "2026-09-22T09:12:00Z")).toEqual({ done: true, finished: false });
    getReport.mockResolvedValueOnce(null);
    expect(await pollReportRegenerate(ACCOUNT, null)).toEqual({ done: false, finished: false });
  });

  // #656. The jobs Lambda releases the lease on every exit, so its absence means the run is over.
  // A run that wrote nothing (already current, refused, failed) used to poll the full 6 minutes.
  it("reports the run finished, with nothing new, once the lease is gone and the snapshot has not moved", async () => {
    const { pollReportRegenerate } = await import("./actions");
    leaseHeld.mockResolvedValueOnce(false);
    getReport.mockResolvedValueOnce({ generatedAt: "2026-09-22T09:12:00Z" });
    expect(await pollReportRegenerate(ACCOUNT, "2026-09-22T09:12:00Z")).toEqual({ done: false, finished: true });
    expect(leaseHeld).toHaveBeenCalledWith(DB, KEY);
  });

  it("reports done when the snapshot landed and the lease is gone", async () => {
    const { pollReportRegenerate } = await import("./actions");
    leaseHeld.mockResolvedValueOnce(false);
    getReport.mockResolvedValueOnce({ generatedAt: "2026-09-23T10:00:00Z" });
    expect(await pollReportRegenerate(ACCOUNT, "2026-09-22T09:12:00Z")).toEqual({ done: true, finished: true });
  });

  // The Lambda saves the report and THEN releases the lease. Read together, a poll could see the
  // lease gone and the old snapshot, and call a run that just succeeded one that wrote nothing.
  it("reads the lease before it starts reading the snapshot", async () => {
    const { pollReportRegenerate } = await import("./actions");
    let answer!: (held: boolean) => void;
    leaseHeld.mockImplementationOnce(() => new Promise<boolean>((resolve) => (answer = resolve)));
    const polled = pollReportRegenerate(ACCOUNT, "2026-09-22T09:12:00Z");
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(leaseHeld).toHaveBeenCalledOnce();
    expect(getReport).not.toHaveBeenCalled();
    answer(false);
    getReport.mockResolvedValueOnce({ generatedAt: "2026-09-23T10:00:00Z" });
    expect(await polled).toEqual({ done: true, finished: true });
  });

  it("keeps polling, as before, when the lease cannot be read", async () => {
    const { pollReportRegenerate } = await import("./actions");
    leaseHeld.mockRejectedValueOnce(new Error("connection refused"));
    getReport.mockResolvedValueOnce({ generatedAt: "2026-09-22T09:12:00Z" });
    expect(await pollReportRegenerate(ACCOUNT, "2026-09-22T09:12:00Z")).toEqual({ done: false, finished: false });
  });

  // An unread snapshot is not "no new report": the run may well have saved one.
  it("keeps polling when the snapshot cannot be read, even with the lease gone", async () => {
    const { pollReportRegenerate } = await import("./actions");
    leaseHeld.mockResolvedValueOnce(false);
    getReport.mockRejectedValueOnce(new Error("SlowDown"));
    expect(await pollReportRegenerate(ACCOUNT, "2026-09-22T09:12:00Z")).toEqual({ done: false, finished: false });
  });

  it("does not read the lease for an account the member cannot see", async () => {
    const { pollReportRegenerate } = await import("./actions");
    getForTenant.mockResolvedValueOnce(null);
    expect(await pollReportRegenerate(ACCOUNT, null)).toEqual({ done: false, finished: false });
    expect(leaseHeld).not.toHaveBeenCalled();
  });
});
