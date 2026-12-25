// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { applyMemberScope, type ScopeWriteDeps } from "./scope-core";

/**
 * fakeDeps({ ownedAccountIds }) fakes the two collaborators applyMemberScope needs:
 * resolveAccountUuids (backed by ScopesRepo.resolveAccountUuids in production, which drops any
 * account id the tenant does not own) and write (the transactional persist). Defaulting
 * ownedAccountIds to undefined means "everything is owned", matching a tenant that owns every id
 * it is asked about.
 */
function fakeDeps({ ownedAccountIds }: { ownedAccountIds?: string[] } = {}): ScopeWriteDeps & {
  written: { membershipId: string; scoped: boolean; accountIds: string[] } | null;
} {
  const deps = {
    written: null as { membershipId: string; scoped: boolean; accountIds: string[] } | null,
    async resolveAccountUuids(accountIds: string[]): Promise<string[]> {
      if (!ownedAccountIds) return accountIds;
      return accountIds.filter((id) => ownedAccountIds.includes(id));
    },
    async write(membershipId: string, scoped: boolean, accountIds: string[]): Promise<void> {
      deps.written = { membershipId, scoped, accountIds };
    },
  };
  return deps;
}

// Pure core, so the rules are testable without a session or a database.
describe("applyMemberScope", () => {
  it("refuses to scope an admin membership", async () => {
    await expect(
      applyMemberScope(fakeDeps(), { membershipId: "m1", role: "admin" }, true, ["111111111111"]),
    ).rejects.toThrow(/admin/i);
  });

  it("scopes an editor to the requested accounts", async () => {
    const deps = fakeDeps();
    await applyMemberScope(deps, { membershipId: "m1", role: "editor" }, true, ["111111111111"]);
    expect(deps.written).toEqual({ membershipId: "m1", scoped: true, accountIds: ["111111111111"] });
  });

  it("clearing scope writes scoped=false and no grants", async () => {
    const deps = fakeDeps();
    await applyMemberScope(deps, { membershipId: "m1", role: "viewer" }, false, ["111111111111"]);
    expect(deps.written).toEqual({ membershipId: "m1", scoped: false, accountIds: [] });
  });

  it("drops account ids that do not belong to the tenant", async () => {
    const deps = fakeDeps({ ownedAccountIds: ["111111111111"] });
    await applyMemberScope(deps, { membershipId: "m1", role: "editor" }, true, [
      "111111111111",
      "999999999999",
    ]);
    expect(deps.written!.accountIds).toEqual(["111111111111"]);
  });
});
