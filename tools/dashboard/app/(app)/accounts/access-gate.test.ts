// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { Forbidden } from "@/lib/auth/errors";

// An outsider can still POST directly to a mutating server action;
// the (app) layout gate cannot stop that because Next runs the action before the layout.
// These tests pin that triggerRun runs the access gate first and refuses when it throws.
//
// requireTenantAccess (the membership gate) and the role gate are SEPARATE concerns and both have
// to run. Routing the role check through auditedGate did not fold the access gate into it, so the
// ordering asserted here is the thing that keeps an outsider out.

const requireRole = vi.fn();
class Blocked extends Error {
  constructor() {
    super("blocked");
    this.name = "Blocked";
  }
}
const requireTenantAccess = vi.fn();
const auditedGate = vi.fn();
const recordFor = vi.fn(async () => undefined);

vi.mock("@/lib/auth/rbac", () => ({ requireRole }));
vi.mock("@/lib/entitlement/guard", () => ({ requireTenantAccess }));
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
  resolveTenant: async () => ({ tenantId: "t-1" }),
}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

beforeEach(() => {
  vi.clearAllMocks();
  requireRole.mockResolvedValue(undefined);
  auditedGate.mockResolvedValue({
    ok: true,
    ctx: { tenantId: "t-1", userId: "u-1", email: "a@example.com", role: "admin" },
  });
});

describe("triggerRun access gate", () => {
  it("refuses an outsider before the role check or any AWS work", async () => {
    requireTenantAccess.mockRejectedValue(new Blocked());
    const { triggerRun } = await import("./actions");
    await expect(triggerRun("111122223333", "cost-watchdog")).rejects.toBeInstanceOf(Blocked);
    // The gate is the first thing the action does, so nothing downstream is reached.
    expect(auditedGate).not.toHaveBeenCalled();
  });

  it("proceeds past the gate for an allowed tenant (reaches the editor role check)", async () => {
    requireTenantAccess.mockResolvedValue(undefined);
    auditedGate.mockResolvedValue({ ok: false });
    const { triggerRun } = await import("./actions");
    expect(await triggerRun("111122223333", "cost-watchdog")).toEqual({
      ok: false,
      message: "Editors only.",
    });
    expect(requireTenantAccess).toHaveBeenCalledTimes(1);
    // The denial row is the gate's job, so the action itself records nothing extra.
    expect(recordFor).not.toHaveBeenCalled();
  });
});

describe("startTeardown access gate", () => {
  it("refuses an outsider before anything else", async () => {
    requireTenantAccess.mockRejectedValue(new Blocked());
    const { startTeardown } = await import("./actions");
    await expect(startTeardown("111122223333")).rejects.toBeInstanceOf(Blocked);
    expect(auditedGate).not.toHaveBeenCalled();
  });
});

// The four polls must NOT take the auditing gate: they run on an interval, so a viewer sitting on
// the page would fill the customer's activity view with denial rows (spec section 7.2).
describe("polling actions stay on the non-auditing gate", () => {
  it("pollForNewRun refuses a non-editor without writing an audit row", async () => {
    requireTenantAccess.mockResolvedValue(undefined);
    requireRole.mockRejectedValue(new Forbidden());
    const { pollForNewRun } = await import("./actions");
    expect(await pollForNewRun("111122223333", "cost-watchdog", null)).toEqual({ newRun: false });
    expect(auditedGate).not.toHaveBeenCalled();
  });

  it("checkConnection refuses a non-admin without writing an audit row", async () => {
    requireTenantAccess.mockResolvedValue(undefined);
    requireRole.mockRejectedValue(new Forbidden());
    const { checkConnection } = await import("./actions");
    expect(await checkConnection("111122223333")).toEqual({
      state: "error",
      message: "Admins only.",
    });
    expect(auditedGate).not.toHaveBeenCalled();
  });
});
