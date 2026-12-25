// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const auditedGate = vi.fn();
// Rest-typed so the assertions below can index into mock.calls; a bare vi.fn() infers a
// zero-argument signature and tsc rejects calls[0][1].
const recordFor = vi.fn(async (..._args: unknown[]) => undefined);
const updateLabel = vi.fn(async () => undefined);
const listSummariesForTenant = vi.fn(async () => [{ accountId: "111122223333", label: "Prod" }]);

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
  getAccountsRepo: () => ({ updateLabel, listSummariesForTenant }),
}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

beforeEach(() => {
  vi.clearAllMocks();
  listSummariesForTenant.mockResolvedValue([{ accountId: "111122223333", label: "Prod" }]);
  auditedGate.mockResolvedValue({
    ok: true,
    ctx: { tenantId: "t-1", userId: "u-1", email: "a@example.com", role: "admin" },
  });
});

describe("renameConnection", () => {
  it("refuses non-admins", async () => {
    auditedGate.mockResolvedValue({ ok: false });
    const { renameConnection } = await import("./actions");
    expect(await renameConnection("111122223333", "New name")).toEqual({
      ok: false,
      message: "Renaming a connection requires an admin role.",
    });
    expect(updateLabel).not.toHaveBeenCalled();
  });

  it("rejects a blank name", async () => {
    const { renameConnection } = await import("./actions");
    const r = await renameConnection("111122223333", "   ");
    expect(r.ok).toBe(false);
    expect(updateLabel).not.toHaveBeenCalled();
  });

  it("rejects a name over 100 characters", async () => {
    const { renameConnection } = await import("./actions");
    const r = await renameConnection("111122223333", "x".repeat(101));
    expect(r.ok).toBe(false);
    expect(updateLabel).not.toHaveBeenCalled();
  });

  // The account id arrives from the client, so the write must be scoped to a connection
  // the tenant actually holds — never trusted as given.
  it("refuses an account the tenant does not hold", async () => {
    listSummariesForTenant.mockResolvedValue([{ accountId: "999988887777", label: "Other" }]);
    const { renameConnection } = await import("./actions");
    expect(await renameConnection("111122223333", "Mine now")).toEqual({
      ok: false,
      message: "That connection no longer exists.",
    });
    expect(updateLabel).not.toHaveBeenCalled();
  });

  it("saves a trimmed name for an account the tenant holds", async () => {
    const { renameConnection } = await import("./actions");
    expect(await renameConnection("111122223333", "  Production  ")).toEqual({ ok: true });
    expect(updateLabel).toHaveBeenCalledWith("t-1", "111122223333", "Production");
  });

  // A rename is only meaningful in the log if the row says what it was called before, which has
  // to be read before the update overwrites it.
  it("records the old and new label on success", async () => {
    const { renameConnection } = await import("./actions");
    await renameConnection("111122223333", "Production");
    expect(recordFor).toHaveBeenCalledTimes(1);
    const call = recordFor.mock.calls[0]!;
    expect(call[1]).toBe("account.renamed");
    expect(call[2]).toBe("success");
    expect(call[3]).toMatchObject({ type: "connected_account", id: "111122223333" });
    expect(call[4]).toEqual({ from: "Prod", to: "Production" });
  });

  it("records nothing when the connection is not the tenant's", async () => {
    listSummariesForTenant.mockResolvedValue([{ accountId: "999988887777", label: "Other" }]);
    const { renameConnection } = await import("./actions");
    await renameConnection("111122223333", "Mine now");
    expect(recordFor).not.toHaveBeenCalled();
  });

  // The label already saved by the time this write runs, so a failed audit insert must not turn
  // it into a reported failure (spec section 7.3, via auditBestEffort).
  it("still reports success when the audit write fails", async () => {
    recordFor.mockRejectedValueOnce(new Error("db down"));
    const { renameConnection } = await import("./actions");
    expect(await renameConnection("111122223333", "Production")).toEqual({ ok: true });
    expect(updateLabel).toHaveBeenCalledWith("t-1", "111122223333", "Production");
  });
});
