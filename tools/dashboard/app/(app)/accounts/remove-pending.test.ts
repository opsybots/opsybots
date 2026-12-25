// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

// removePending deletes a connected-account row outright, which is squarely the class of action
// the audit log exists to capture: "who removed our AWS connection". The label it records has to be
// read BEFORE the delete, because afterwards there is no row left to name.

const auditedGate = vi.fn();
// Rest-typed so the assertions below can index into mock.calls; a bare vi.fn() infers a
// zero-argument signature and tsc rejects calls[0][1].
const recordFor = vi.fn(async (..._args: unknown[]) => undefined);
const remove = vi.fn(async () => undefined);
const listSummariesForTenant = vi.fn(async () => [
  { accountId: "111122223333", label: "Prod", status: "active" },
]);

vi.mock("@/lib/auth/rbac", () => ({ requireRole: vi.fn() }));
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
  resolveTenant: async () => ({ tenantId: "t-1", userId: "u-1", role: "admin" }),
}));
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ remove, listSummariesForTenant }),
}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

beforeEach(() => {
  vi.clearAllMocks();
  listSummariesForTenant.mockResolvedValue([
    { accountId: "111122223333", label: "Prod", status: "active" },
  ]);
  auditedGate.mockResolvedValue({
    ok: true,
    ctx: { tenantId: "t-1", userId: "u-1", email: "a@example.com", role: "admin" },
  });
});

describe("removePending", () => {
  it("refuses non-admins and removes nothing", async () => {
    auditedGate.mockResolvedValue({ ok: false });
    const { removePending } = await import("./actions");
    expect(await removePending("111122223333")).toEqual({ ok: false, message: "Admins only." });
    expect(remove).not.toHaveBeenCalled();
    // The gate already wrote the denial; the action must not add a second row.
    expect(recordFor).not.toHaveBeenCalled();
  });

  it("removes the connection and records it as a disconnect", async () => {
    const { removePending } = await import("./actions");
    expect(await removePending("111122223333")).toEqual({ ok: true });
    expect(remove).toHaveBeenCalledWith("t-1", "111122223333");
    expect(recordFor).toHaveBeenCalledTimes(1);
    const call = recordFor.mock.calls[0]!;
    expect(call[1]).toBe("account.disconnected");
    expect(call[2]).toBe("success");
    // The label is the connection's display name, frozen while the row still existed.
    expect(call[3]).toEqual({
      type: "connected_account",
      id: "111122223333",
      label: "Prod",
    });
    expect(call[4]).toMatchObject({ status: "active" });
  });

  // No summary row means the tenant holds no connection with that id (the listing has no status
  // filter), so the tenant-scoped delete removed nothing. Recording a success there would forge an
  // account.disconnected row labelled with a caller-supplied id, in an append-only log we show to
  // customers, and any admin could mint one with a crafted POST. The caller-visible answer is
  // deliberately unchanged; only the log row is suppressed.
  it("records nothing when the tenant holds no such connection", async () => {
    listSummariesForTenant.mockResolvedValue([]);
    const { removePending } = await import("./actions");
    expect(await removePending("999988887777")).toEqual({ ok: true });
    expect(remove).toHaveBeenCalledWith("t-1", "999988887777");
    expect(recordFor).not.toHaveBeenCalled();
  });
});
