// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { Forbidden } from "@/lib/auth/errors";
import { GENERATED_DEFAULT_ARTIFACT_VERSION, ONBOARDING_AGENTS_DATA } from "@/lib/agents.generated";
import { CHECKED_RECENTLY, COULDNT_CHECK } from "@/lib/update-check/check-now";
import { OPS_EVENTS } from "@/lib/observability/ops-event";
import { MANAGED_ACCOUNT_RECHECK, RECHECK_FAILED } from "@/lib/updates/copy";

/**
 * Settings, Updates' two actions (customer-edition check-in and updates spec 4.3 "Check now" and 4.7
 * "Progress and failures"): Check now runs the update check and the account refresh once, and an account's
 * Check again runs the account page's recheck, reads that one account's agent versions and stores
 * them, so the step ticks off without waiting for the daily job. Both are admin only, behind the
 * membership gate every (app) action calls first.
 */

const h = vi.hoisted(() => ({
  requireTenantAccess: vi.fn(),
  requireRole: vi.fn(),
  resolveTenant: vi.fn(),
  checkNowLive: vi.fn(),
  recheckUpgrade: vi.fn(),
  getForTenant: vi.fn(),
  describeAgentLambda: vi.fn(),
  contextForAccount: vi.fn(),
  mergeAccount: vi.fn(),
  makeReleaseCheckRepo: vi.fn(),
  getDb: vi.fn(),
  revalidatePath: vi.fn(),
  logSystemError: vi.fn(),
  loadUpdatePlan: vi.fn(),
  unstable_rethrow: vi.fn(),
}));
vi.mock("@/lib/entitlement/guard", () => ({ requireTenantAccess: h.requireTenantAccess }));
vi.mock("@/lib/auth/rbac", () => ({ requireRole: h.requireRole }));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: h.resolveTenant }));
vi.mock("@/lib/update-check/check-now-live", () => ({ checkNowLive: h.checkNowLive }));
vi.mock("@/app/(app)/accounts/actions", () => ({ recheckUpgrade: h.recheckUpgrade }));
vi.mock("@/lib/tenancy/accounts-repo", () => ({ getAccountsRepo: () => ({ getForTenant: h.getForTenant }) }));
vi.mock("@/lib/aws/lambda", () => ({ describeAgentLambda: h.describeAgentLambda }));
vi.mock("@/lib/multiaccount/context", () => ({ contextForAccount: h.contextForAccount }));
vi.mock("@/lib/updates/release-check-repo", () => ({ makeReleaseCheckRepo: h.makeReleaseCheckRepo }));
vi.mock("@/lib/tenancy/db", () => ({ getDb: h.getDb }));
vi.mock("next/cache", () => ({ revalidatePath: h.revalidatePath }));
vi.mock("next/navigation", () => ({ unstable_rethrow: h.unstable_rethrow }));
vi.mock("@/lib/updates/load", () => ({ loadUpdatePlan: h.loadUpdatePlan }));
vi.mock("@/lib/observability/ops-event", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/observability/ops-event")>()),
  logSystemError: h.logSystemError,
}));

import { checkNowAction, recheckAccountAction } from "./actions";

const ACCOUNT = {
  accountId: "210987654321",
  label: "Production",
  roleArn: "arn:aws:iam::210987654321:role/opsybots-dashboard-reader",
  externalId: "ext",
  region: "eu-west-1",
  resourcePrefix: "opsybots",
  stackName: "opsybots-onboarding",
  managedByStack: null,
};
const CTX = { marker: "reader-context" };
const DB = { marker: "root-db" };

class Blocked extends Error {
  constructor() {
    super("blocked");
    this.name = "Blocked";
  }
}

beforeEach(() => {
  for (const fn of Object.values(h)) fn.mockReset();
  h.requireTenantAccess.mockResolvedValue(undefined);
  h.requireRole.mockResolvedValue(undefined);
  h.resolveTenant.mockResolvedValue({ tenantId: "t-1", scope: { kind: "all" } });
  h.getForTenant.mockResolvedValue(ACCOUNT);
  h.contextForAccount.mockReturnValue(CTX);
  h.getDb.mockReturnValue(DB);
  h.makeReleaseCheckRepo.mockReturnValue({ mergeAccount: h.mergeAccount });
  h.mergeAccount.mockResolvedValue(undefined);
  h.recheckUpgrade.mockResolvedValue({ ok: true, current: true, reconciled: 0 });
  h.describeAgentLambda.mockResolvedValue({ exists: true, artifact_version: GENERATED_DEFAULT_ARTIFACT_VERSION });
  // Nothing for the dashboard to take, so an account is compared with the running version.
  h.loadUpdatePlan.mockResolvedValue({ check: "ok", plan: null });
  // Next's own: rethrows only its control-flow errors (a redirect, a not-found), which carry a digest.
  h.unstable_rethrow.mockImplementation((err: unknown) => {
    if (typeof (err as { digest?: unknown })?.digest === "string" && (err as { digest: string }).digest.startsWith("NEXT_")) throw err;
  });
});

describe("checkNowAction", () => {
  it("runs the membership gate first, before anything else", async () => {
    h.requireTenantAccess.mockRejectedValue(new Blocked());
    await expect(checkNowAction()).rejects.toBeInstanceOf(Blocked);
    expect(h.requireRole).not.toHaveBeenCalled();
    expect(h.checkNowLive).not.toHaveBeenCalled();
  });

  it("refuses a non-admin without checking", async () => {
    h.requireRole.mockRejectedValue(new Forbidden("requires admin, caller is editor"));
    expect(await checkNowAction()).toEqual({ ok: false, message: "Admins only." });
    expect(h.requireRole).toHaveBeenCalledWith("admin");
    expect(h.checkNowLive).not.toHaveBeenCalled();
  });

  it("runs the update check with the account refresh, Check now's default", async () => {
    h.checkNowLive.mockResolvedValue({ ok: true, outcome: { index: "ok", error: null } });
    expect(await checkNowAction()).toEqual({ ok: true });
    expect(h.checkNowLive).toHaveBeenCalledExactlyOnceWith();
    expect(h.revalidatePath).toHaveBeenCalledWith("/settings/updates");
  });

  it("hands back the once-a-minute refusal and the could-not-check message", async () => {
    h.checkNowLive.mockResolvedValueOnce({ ok: false, message: CHECKED_RECENTLY });
    expect(await checkNowAction()).toEqual({ ok: false, message: CHECKED_RECENTLY });
    h.checkNowLive.mockResolvedValueOnce({ ok: false, message: COULDNT_CHECK });
    expect(await checkNowAction()).toEqual({ ok: false, message: COULDNT_CHECK });
  });
});

describe("recheckAccountAction", () => {
  it("runs the membership gate first, before anything else", async () => {
    h.requireTenantAccess.mockRejectedValue(new Blocked());
    await expect(recheckAccountAction(ACCOUNT.accountId)).rejects.toBeInstanceOf(Blocked);
    expect(h.recheckUpgrade).not.toHaveBeenCalled();
  });

  it("refuses a non-admin without rechecking, reading or storing anything", async () => {
    h.requireRole.mockRejectedValue(new Forbidden("requires admin, caller is viewer"));
    expect(await recheckAccountAction(ACCOUNT.accountId)).toEqual({ ok: false, message: "Admins only." });
    expect(h.requireRole).toHaveBeenCalledWith("admin");
    expect(h.recheckUpgrade).not.toHaveBeenCalled();
    expect(h.describeAgentLambda).not.toHaveBeenCalled();
    expect(h.mergeAccount).not.toHaveBeenCalled();
  });

  it("recheckAccountAction refuses a managed account", async () => {
    h.getForTenant.mockResolvedValue({ ...ACCOUNT, managedByStack: "arn:aws:cloudformation:eu-west-1:210987654321:stack/opsybots-dashboard/x" });
    expect(await recheckAccountAction(ACCOUNT.accountId)).toEqual({ ok: false, message: MANAGED_ACCOUNT_RECHECK });
    expect(h.recheckUpgrade).not.toHaveBeenCalled();
    expect(h.describeAgentLambda).not.toHaveBeenCalled();
    expect(h.mergeAccount).not.toHaveBeenCalled();
  });

  it("rechecks, reads that one account's agents and merges ONE entry through the root db", async () => {
    h.recheckUpgrade.mockResolvedValue({ ok: true, current: true, reconciled: 2 });
    expect(await recheckAccountAction(ACCOUNT.accountId)).toEqual({ ok: true, state: "done", reconciled: 2 });

    expect(h.recheckUpgrade).toHaveBeenCalledExactlyOnceWith(ACCOUNT.accountId);
    expect(h.getForTenant).toHaveBeenCalledWith("t-1", ACCOUNT.accountId, { kind: "all" });
    // One GetFunction per agent, each through this account's reader context.
    expect(h.describeAgentLambda).toHaveBeenCalledTimes(ONBOARDING_AGENTS_DATA.length);
    for (const [index, agent] of ONBOARDING_AGENTS_DATA.entries()) {
      expect(h.describeAgentLambda).toHaveBeenNthCalledWith(index + 1, agent.id, CTX);
    }
    expect(h.contextForAccount).toHaveBeenCalledWith(ACCOUNT);

    expect(h.makeReleaseCheckRepo).toHaveBeenCalledWith(DB);
    expect(h.mergeAccount).toHaveBeenCalledTimes(1);
    const [entry, at] = h.mergeAccount.mock.calls[0]!;
    expect(entry).toEqual({
      connectedAccountId: ACCOUNT.accountId,
      awsAccountId: ACCOUNT.accountId,
      lowest: GENERATED_DEFAULT_ARTIFACT_VERSION,
      readAt: (at as Date).toISOString(),
    });
    expect(at).toBeInstanceOf(Date);
    expect(h.revalidatePath).toHaveBeenCalledWith("/settings/updates");
  });

  it("is to do while an agent is behind the dashboard's own version, and still stores what it read", async () => {
    h.describeAgentLambda.mockImplementation(async (agentId: string) => ({
      exists: true,
      artifact_version: agentId === ONBOARDING_AGENTS_DATA[1]!.id ? "v0.1.0" : GENERATED_DEFAULT_ARTIFACT_VERSION,
    }));
    h.recheckUpgrade.mockResolvedValue({ ok: true, current: false, reconciled: 0 });
    expect(await recheckAccountAction(ACCOUNT.accountId)).toEqual({ ok: true, state: "todo", reconciled: 0 });
    expect(h.mergeAccount.mock.calls[0]![0]).toMatchObject({ lowest: "v0.1.0" });
  });

  it("is unknown, not to do, when an agent cannot be read, and stores the account as unknown", async () => {
    h.describeAgentLambda.mockRejectedValue(Object.assign(new Error("denied"), { name: "AccessDeniedException" }));
    expect(await recheckAccountAction(ACCOUNT.accountId)).toEqual({ ok: true, state: "unknown", reconciled: 0 });
    expect(h.mergeAccount.mock.calls[0]![0]).toMatchObject({ lowest: "unknown" });
  });

  it("is done for an account with no agent stack at all", async () => {
    h.describeAgentLambda.mockResolvedValue({ exists: false });
    expect(await recheckAccountAction(ACCOUNT.accountId)).toEqual({ ok: true, state: "done", reconciled: 0 });
    expect(h.mergeAccount.mock.calls[0]![0]).toMatchObject({ lowest: "none" });
  });

  it("is waiting, as the page shows it, while the dashboard has an update of its own to take", async () => {
    h.loadUpdatePlan.mockResolvedValue({
      check: "ok",
      plan: { target: { version: "v99.0.0", line: "99.0", kind: "feature" }, security: false },
    });
    expect(await recheckAccountAction(ACCOUNT.accountId)).toEqual({ ok: true, state: "waiting", reconciled: 0 });
    // The read is stored all the same.
    expect(h.mergeAccount).toHaveBeenCalledTimes(1);
  });

  it("lets Next's own control-flow errors through instead of answering with a retry message", async () => {
    const redirect = Object.assign(new Error("NEXT_REDIRECT"), { digest: "NEXT_REDIRECT;replace;/no-access;307;" });
    h.getForTenant.mockRejectedValueOnce(redirect);
    await expect(recheckAccountAction(ACCOUNT.accountId)).rejects.toBe(redirect);
    expect(h.logSystemError).not.toHaveBeenCalled();
  });

  it("passes the recheck's refusal through and stores nothing", async () => {
    h.recheckUpgrade.mockResolvedValue({ ok: false, message: "Account is not active." });
    expect(await recheckAccountAction(ACCOUNT.accountId)).toEqual({ ok: false, message: "Account is not active." });
    expect(h.describeAgentLambda).not.toHaveBeenCalled();
    expect(h.mergeAccount).not.toHaveBeenCalled();
  });

  it("says the account is not active when it is gone or no longer active, since a retry cannot help", async () => {
    // getForTenant reads active rows only, so a removed, disabled or disconnecting account reads null here.
    h.getForTenant.mockResolvedValueOnce(null);
    expect(await recheckAccountAction(ACCOUNT.accountId)).toEqual({ ok: false, message: "Account is not active." });
    expect(h.recheckUpgrade).not.toHaveBeenCalled();
    expect(h.describeAgentLambda).not.toHaveBeenCalled();
    expect(h.mergeAccount).not.toHaveBeenCalled();
    expect(h.logSystemError).not.toHaveBeenCalled();
  });

  it("answers with a retry message when the store cannot be written", async () => {
    const err = Object.assign(new Error("conflict"), { name: "DatabaseError" });
    h.mergeAccount.mockRejectedValueOnce(err);
    expect(await recheckAccountAction(ACCOUNT.accountId)).toEqual({ ok: false, message: RECHECK_FAILED });
    // Logged as a failed account refresh, by error NAME (the helper's rule), beside Check now's.
    expect(h.logSystemError).toHaveBeenCalledExactlyOnceWith(OPS_EVENTS.updateCheckFailure, err, { via: "check-again" });
    // Asked first whether the error is Next's own, before it is logged and answered.
    expect(h.unstable_rethrow).toHaveBeenCalledWith(err);
    expect(h.unstable_rethrow.mock.invocationCallOrder.at(-1)!).toBeLessThan(h.logSystemError.mock.invocationCallOrder[0]!);
  });
});
