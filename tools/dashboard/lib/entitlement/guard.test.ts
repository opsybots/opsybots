// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { NoAccessError } from "@/lib/auth/errors";

const { resolveTenant, redirect } = vi.hoisted(() => ({
  resolveTenant: vi.fn(),
  redirect: vi.fn((url: string) => {
    throw new Error("REDIRECT:" + url);
  }),
}));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant }));
vi.mock("next/navigation", () => ({ redirect }));

import { requireTenantAccess } from "./guard";

// Called by the (app) layout and by the (app) server actions, which run BEFORE the layout can.
// lib/entitlement/membership.test.ts runs the real thing against a database.
describe("requireTenantAccess", () => {
  beforeEach(() => {
    resolveTenant.mockReset();
    redirect.mockClear();
  });

  it("refuses a caller with no tenant membership (redirect to /no-access)", async () => {
    resolveTenant.mockRejectedValueOnce(new NoAccessError("no membership"));
    await expect(requireTenantAccess()).rejects.toThrow("REDIRECT:/no-access");
  });

  it("lets a member through", async () => {
    resolveTenant.mockResolvedValueOnce({ tenantId: "t1", role: "viewer" });
    await expect(requireTenantAccess()).resolves.toBeUndefined();
    expect(redirect).not.toHaveBeenCalled();
  });

  it("does not let anyone through when the membership cannot be read", async () => {
    resolveTenant.mockRejectedValueOnce(new Error("database unavailable"));
    await expect(requireTenantAccess()).rejects.toThrow("database unavailable");
    expect(redirect).not.toHaveBeenCalled();
  });
});
