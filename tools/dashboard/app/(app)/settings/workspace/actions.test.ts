// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";

// Every test builds its own doubles through a setup helper instead of sharing hoisted vi.mock
// factories. A vi.doMock registration persists for the rest of the FILE and overrides a hoisted
// vi.mock, so mixing the two is only correct while the doMock tests happen to run last. That held
// by file order alone until --sequence.shuffle stopped honouring it (#235). Three of the four
// tests below were passing by luck rather than by isolation: the leaked requireRole resolved,
// which happened to be what they wanted.
async function setupRename(opts: { admin: boolean }) {
  vi.resetModules();
  // The REAL Forbidden, imported after the reset: ./actions below re-evaluates @/lib/auth/errors
  // from the fresh registry, so a top-level import here would be a stale class and the action's
  // `instanceof Forbidden` would miss it. No test mocks @/lib/auth/errors; NoAccessError has many
  // direct importers that must keep the real module.
  const { Forbidden } = await import("@/lib/auth/errors");
  const rename = vi.fn(async () => undefined);
  vi.doMock("@/lib/auth/rbac", () => ({
    requireRole: vi.fn(async () => {
      if (!opts.admin) throw new Forbidden();
    }),
  }));
  vi.doMock("@/lib/tenancy/current-tenant", () => ({
    resolveTenant: async () => ({ tenantId: "t-1", userId: "u-1", role: "admin", name: "Acme" }),
  }));
  vi.doMock("@/lib/tenancy/tenant-repo", () => ({ getTenantRepo: () => ({ rename }) }));
  vi.doMock("next/cache", () => ({ revalidatePath: vi.fn() }));

  const { renameWorkspace } = await import("./actions");
  return { renameWorkspace, rename };
}

describe("renameWorkspace", () => {
  it("refuses non-admins", async () => {
    const { renameWorkspace, rename } = await setupRename({ admin: false });
    expect(await renameWorkspace("New name")).toEqual({
      ok: false,
      message: "Renaming a workspace requires an admin role.",
    });
    expect(rename).not.toHaveBeenCalled();
  });

  it("rejects an empty name", async () => {
    const { renameWorkspace, rename } = await setupRename({ admin: true });
    const r = await renameWorkspace("   ");
    expect(r.ok).toBe(false);
    expect(rename).not.toHaveBeenCalled();
  });

  it("rejects a name over 100 characters", async () => {
    const { renameWorkspace, rename } = await setupRename({ admin: true });
    const r = await renameWorkspace("x".repeat(101));
    expect(r.ok).toBe(false);
    expect(rename).not.toHaveBeenCalled();
  });

  it("renames and trims for an admin", async () => {
    const { renameWorkspace, rename } = await setupRename({ admin: true });
    expect(await renameWorkspace("  Beta LLC  ")).toEqual({ ok: true });
    expect(rename).toHaveBeenCalledWith("t-1", "Beta LLC");
  });
});
