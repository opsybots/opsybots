// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { STACK_MANAGED_REFUSAL } from "@/lib/onboarding/stack-managed";

// The four fleet actions that change or remove an account's agents refuse an account the dashboard's
// own stack manages, even when called directly. Each is asserted to refuse BEFORE any AWS-facing or
// state-changing call: the repo's mark methods, the live health read and the probes are never reached.

const requireRole = vi.fn();
const requireTenantAccess = vi.fn();
const markTearingDown = vi.fn();
const markDisconnecting = vi.fn();
const getForTenant = vi.fn();
const getAccountHealth = vi.fn();
const probeConnection = vi.fn();
const reconcileAccountSchedules = vi.fn();
const getForTeardown = vi.fn();
const remove = vi.fn();
const finishDisconnect = vi.fn();
const deleteForAccount = vi.fn();
const auditedGate = vi.fn();

vi.mock("@/lib/auth/rbac", () => ({ requireRole }));
vi.mock("@/lib/entitlement/guard", () => ({ requireTenantAccess }));
vi.mock("@/lib/audit/gate", () => ({
  auditedGate,
  recordFor: vi.fn(async () => undefined),
  auditBestEffort: async () => undefined,
}));
vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: async () => ({ tenantId: "t-1", scope: { kind: "all" } }),
}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ getForTeardown, getForTenant, markTearingDown, markDisconnecting, remove, finishDisconnect }),
}));
vi.mock("@/lib/tenancy/schedules-repo", () => ({ getSchedulesRepo: () => ({ deleteForAccount }) }));
vi.mock("@/lib/fleet/account-health", () => ({ getAccountHealth }));
vi.mock("@/lib/fleet/reconcile-account", () => ({ reconcileAccountSchedules }));
vi.mock("@/lib/onboarding/verify", () => ({
  probeConnection,
  liveProbeDeps: {},
  probeBedrockAccess: vi.fn(),
  liveBedrockProbeDeps: {},
}));

const managedRow = {
  accountId: "111122223333",
  status: "active",
  region: "us-east-1",
  resourcePrefix: "opsybots",
  bucket: null,
  roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
  externalId: "ext",
  stackName: "dash-agents",
  managedByStack: "arn:aws:cloudformation:us-east-1:111122223333:stack/dash/1",
};

beforeEach(() => {
  vi.clearAllMocks();
  requireRole.mockResolvedValue(undefined);
  requireTenantAccess.mockResolvedValue(undefined);
  getForTeardown.mockResolvedValue(managedRow);
  auditedGate.mockResolvedValue({ ok: true, ctx: { tenantId: "t-1", userId: "u-1", email: "a@example.com", role: "admin" } });
});

function expectNothingReached() {
  expect(markTearingDown).not.toHaveBeenCalled();
  expect(markDisconnecting).not.toHaveBeenCalled();
  expect(getAccountHealth).not.toHaveBeenCalled();
  expect(probeConnection).not.toHaveBeenCalled();
  expect(reconcileAccountSchedules).not.toHaveBeenCalled();
  expect(getForTenant).not.toHaveBeenCalled();
  expect(remove).not.toHaveBeenCalled();
  expect(finishDisconnect).not.toHaveBeenCalled();
  expect(deleteForAccount).not.toHaveBeenCalled();
}

describe("a managed account", () => {
  it("startTeardown refuses a managed account with STACK_MANAGED_REFUSAL before any AWS call", async () => {
    const { startTeardown } = await import("./actions");
    expect(await startTeardown("111122223333")).toEqual({ ok: false, message: STACK_MANAGED_REFUSAL });
    expectNothingReached();
  });

  it("startDisconnect refuses a managed account with STACK_MANAGED_REFUSAL before any AWS call", async () => {
    const { startDisconnect } = await import("./actions");
    expect(await startDisconnect("111122223333")).toEqual({ ok: false, message: STACK_MANAGED_REFUSAL });
    expectNothingReached();
  });

  it("startUpgrade refuses a managed account with STACK_MANAGED_REFUSAL before any AWS call", async () => {
    const { startUpgrade } = await import("./actions");
    expect(await startUpgrade("111122223333")).toEqual({ ok: false, message: STACK_MANAGED_REFUSAL });
    expectNothingReached();
  });

  it("startReconfigure refuses a managed account with STACK_MANAGED_REFUSAL before any AWS call", async () => {
    const { startReconfigure } = await import("./actions");
    const res = await startReconfigure("111122223333", {} as never);
    expect(res).toEqual({ ok: false, message: STACK_MANAGED_REFUSAL });
    expectNothingReached();
  });

  it("confirmTeardown refuses a managed account before any AWS call", async () => {
    const { confirmTeardown } = await import("./actions");
    expect(await confirmTeardown("111122223333")).toEqual({ state: "error", message: STACK_MANAGED_REFUSAL });
    expectNothingReached();
  });

  it("confirmDisconnect refuses a managed account before any AWS call", async () => {
    const { confirmDisconnect } = await import("./actions");
    expect(await confirmDisconnect("111122223333")).toEqual({ state: "error", message: STACK_MANAGED_REFUSAL });
    expectNothingReached();
  });

  it("an unmanaged account is not refused (startTeardown proceeds to mark it)", async () => {
    getForTeardown.mockResolvedValue({ ...managedRow, managedByStack: null });
    const { startTeardown } = await import("./actions");
    const res = await startTeardown("111122223333");
    expect(res).toMatchObject({ ok: true });
    expect(markTearingDown).toHaveBeenCalledTimes(1);
  });
});
