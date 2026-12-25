// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";

// An admin, zero accounts: buildGettingStarted lands on the connect stage, so the funnel
// under test is the two steps an install can take.
vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: async () => ({ role: "admin" }),
}));
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ countActiveOrPending: async () => 0 }),
}));

const { loadGettingStarted } = await import("./getting-started-load");

describe("loadGettingStarted", () => {
  it("offers connect and first-scan, with no subscribe step", async () => {
    const view = await loadGettingStarted("t-1", false);
    expect(view?.steps.map((s) => s.key)).toEqual(["connect", "first-scan"]);
  });
});
