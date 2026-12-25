// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";

/**
 * `setMemberScope` itself, as opposed to the pure `applyMemberScope` core it calls, which
 * scope-core.test.ts covers. A hand-posted form reaches THIS
 * function, not the pure core directly, so the auditedGate("admin") gate, the tenant check, D2's
 * wiring into the action's own code path, and both audit writes all have to be pinned here.
 *
 * `auditedGate`/`recordFor`/`auditBestEffort` are the seam, same shape as
 * app/(app)/members/actions.test.ts and app/(app)/accounts/access-gate.test.ts: `@/lib/audit/gate`
 * is mocked wholesale, so its real implementation (which imports `@/lib/auth/rbac`, and with it the
 * tenancy database) is never loaded. `Forbidden` is NOT mocked: scope-actions.ts and scope-core.ts both
 * import it from `@/lib/auth/errors` directly (a plain, dependency-free class), so the action's
 * `e instanceof Forbidden` catch correctly recognizes what the real, unmocked `applyMemberScope`
 * throws.
 */
const auditedGate = vi.fn();
const recordFor = vi.fn(async (..._args: unknown[]) => undefined);
const auditRecord = vi.fn(async (..._args: unknown[]) => undefined);

let membershipRow: { id: string; tenantId: string; role: string; scoped: boolean; email: string } | null;
let currentGrantedAccountIds: string[];
const setScopedCalls: Array<{ id: string; scoped: boolean }> = [];
const replaceForMembershipCalls: Array<{ id: string; accountIds: string[] }> = [];

function membersRepoStub() {
  return {
    async getById(id: string) {
      return membershipRow && membershipRow.id === id ? membershipRow : null;
    },
    async setScoped(id: string, scoped: boolean) {
      setScopedCalls.push({ id, scoped });
    },
  };
}

// Identity resolution (every requested id is "owned") and a single tracked grant set: the
// uuid/AWS-id distinction is the pure core's own concern (scope-core.test.ts), not this action's.
function scopesRepoStub() {
  return {
    async resolveAccountUuids(_tenantId: string, ids: string[]) {
      return ids;
    },
    async replaceForMembership(membershipId: string, accountIds: string[]) {
      replaceForMembershipCalls.push({ id: membershipId, accountIds });
      currentGrantedAccountIds = accountIds;
    },
    async listAccountIdsForMembership(_membershipId: string) {
      return currentGrantedAccountIds;
    },
  };
}

vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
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
vi.mock("@/lib/audit/audit-repo", () => ({ makeAuditRepo: () => ({ record: auditRecord }) }));
// The real withTx opens a database transaction; here it just runs the body, matching the pattern
// in app/(app)/members/actions.test.ts.
vi.mock("@/lib/tenancy/db", () => ({
  withTx: async (fn: (tx: unknown) => Promise<unknown>) => fn({}),
}));
vi.mock("@/lib/tenancy/memberships-repo", () => ({
  getMembershipsRepo: membersRepoStub,
  makeMembershipsRepo: membersRepoStub,
}));
vi.mock("@/lib/tenancy/scopes-repo", () => ({
  getScopesRepo: scopesRepoStub,
  makeScopesRepo: scopesRepoStub,
}));

const baseCtx = { tenantId: "t-1", userId: "u-1", email: "admin@example.com", role: "admin" };

beforeEach(() => {
  vi.clearAllMocks();
  membershipRow = null;
  currentGrantedAccountIds = [];
  setScopedCalls.length = 0;
  replaceForMembershipCalls.length = 0;
});

describe("setMemberScope", () => {
  it("refuses a non-admin caller (the auditedGate gate)", async () => {
    auditedGate.mockResolvedValue({ ok: false });
    membershipRow = { id: "m1", tenantId: "t-1", role: "editor", scoped: false, email: "e@x.com" };
    const { setMemberScope } = await import("./scope-actions");

    await expect(setMemberScope("m1", true, ["111111111111"])).rejects.toThrow(/admin/i);

    expect(auditedGate).toHaveBeenCalledWith("admin", AUDIT_ACTIONS.memberScopeChanged, {
      type: "membership",
      id: "m1",
    });
    // Refused before any membership lookup or write.
    expect(setScopedCalls).toEqual([]);
    expect(replaceForMembershipCalls).toEqual([]);
  });

  it("refuses a membership belonging to a different tenant (the tenant check)", async () => {
    auditedGate.mockResolvedValue({ ok: true, ctx: baseCtx });
    // Same shape a hand-posted form with a stolen/guessed membership id would produce: the gate's
    // own tenant (t-1) does not own this membership (tenant "other-tenant").
    membershipRow = {
      id: "m1",
      tenantId: "other-tenant",
      role: "editor",
      scoped: false,
      email: "e@x.com",
    };
    const { setMemberScope } = await import("./scope-actions");

    await expect(setMemberScope("m1", true, ["111111111111"])).rejects.toThrow(/not found/i);
    expect(setScopedCalls).toEqual([]);
    expect(replaceForMembershipCalls).toEqual([]);
  });

  it("refuses to scope an admin membership THROUGH THE ACTION, not just the helper", async () => {
    // setMemberScope must reach D2's check by actually calling applyMemberScope on its real path,
    // not merely by the helper enforcing it in isolation: skipping applyMemberScope in
    // scope-actions.ts makes this test fail.
    auditedGate.mockResolvedValue({ ok: true, ctx: baseCtx });
    membershipRow = {
      id: "m1",
      tenantId: "t-1",
      role: "admin",
      scoped: false,
      email: "admin@x.com",
    };
    const { setMemberScope } = await import("./scope-actions");

    await expect(setMemberScope("m1", true, ["111111111111"])).rejects.toThrow(/admin/i);
    // Nothing was written: the refusal happened before either half of the transactional write.
    expect(setScopedCalls).toEqual([]);
    expect(replaceForMembershipCalls).toEqual([]);
  });

  it("writes a success audit row for a successful scope change", async () => {
    auditedGate.mockResolvedValue({ ok: true, ctx: baseCtx });
    membershipRow = {
      id: "m1",
      tenantId: "t-1",
      role: "editor",
      scoped: false,
      email: "editor@x.com",
    };
    const { setMemberScope } = await import("./scope-actions");

    await setMemberScope("m1", true, ["111111111111"]);

    expect(setScopedCalls).toEqual([{ id: "m1", scoped: true }]);
    expect(replaceForMembershipCalls).toEqual([{ id: "m1", accountIds: ["111111111111"] }]);
    expect(recordFor).toHaveBeenCalledWith(
      baseCtx,
      AUDIT_ACTIONS.memberScopeChanged,
      "success",
      { type: "membership", id: "m1", label: "editor@x.com" },
      { scoped: true, accountIds: ["111111111111"] },
      expect.anything(),
    );
  });

  it("writes a denial audit row when D2 refuses to scope an admin membership", async () => {
    auditedGate.mockResolvedValue({ ok: true, ctx: baseCtx });
    membershipRow = {
      id: "m1",
      tenantId: "t-1",
      role: "admin",
      scoped: false,
      email: "admin@x.com",
    };
    const { setMemberScope } = await import("./scope-actions");

    await expect(setMemberScope("m1", true, ["111111111111"])).rejects.toThrow();

    expect(recordFor).toHaveBeenCalledWith(
      baseCtx,
      AUDIT_ACTIONS.memberScopeChanged,
      "failed",
      { type: "membership", id: "m1", label: "admin@x.com" },
      { reason: "admin_cannot_be_scoped", scoped: true, accountIds: ["111111111111"] },
    );
  });

  it("clearing scope writes scoped=false, empty grants, and a success audit row in the same id space", async () => {
    auditedGate.mockResolvedValue({ ok: true, ctx: baseCtx });
    membershipRow = {
      id: "m1",
      tenantId: "t-1",
      role: "viewer",
      scoped: true,
      email: "viewer@x.com",
    };
    currentGrantedAccountIds = ["111111111111"];
    const { setMemberScope } = await import("./scope-actions");

    await setMemberScope("m1", false, []);

    expect(setScopedCalls).toEqual([{ id: "m1", scoped: false }]);
    expect(replaceForMembershipCalls).toEqual([{ id: "m1", accountIds: [] }]);
    expect(recordFor).toHaveBeenCalledWith(
      baseCtx,
      AUDIT_ACTIONS.memberScopeChanged,
      "success",
      { type: "membership", id: "m1", label: "viewer@x.com" },
      { scoped: false, accountIds: [] },
      expect.anything(),
    );
  });
});
