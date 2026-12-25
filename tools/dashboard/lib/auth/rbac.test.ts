// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { assertRole, CAPABILITIES, requireRole, hasRole } from "./rbac";
import { Forbidden, NoAccessError } from "./errors";

vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: vi.fn() }));
import { resolveTenant } from "@/lib/tenancy/current-tenant";

describe("assertRole", () => {
  it("allows when actual rank >= required", () => {
    expect(() => assertRole("admin", "editor")).not.toThrow();
    expect(() => assertRole("editor", "editor")).not.toThrow();
    expect(() => assertRole("admin", "viewer")).not.toThrow();
  });

  it("throws Forbidden when actual rank < required", () => {
    expect(() => assertRole("viewer", "editor")).toThrow(Forbidden);
    expect(() => assertRole("editor", "admin")).toThrow(Forbidden);
  });

  it("maps capabilities to a minimum role", () => {
    expect(CAPABILITIES.read).toBe("viewer");
    expect(CAPABILITIES.suppress).toBe("editor");
    expect(CAPABILITIES.administer).toBe("admin");
  });
});

describe("requireRole (wiring over resolveTenant)", () => {
  const ctx = (role: "viewer" | "editor" | "admin") => ({
    role,
    tenantId: "t1",
    name: "T",
    userId: "u1",
    email: "someone@example.com",
    scope: { kind: "all" as const },
  });

  it("passes when the caller's tenant role is sufficient", async () => {
    vi.mocked(resolveTenant).mockResolvedValue(ctx("editor"));
    await expect(requireRole("editor")).resolves.toBeUndefined();
  });

  it("throws Forbidden when the caller's role is insufficient", async () => {
    vi.mocked(resolveTenant).mockResolvedValue(ctx("viewer"));
    await expect(requireRole("admin")).rejects.toThrow(Forbidden);
  });

  it("propagates NoAccessError for an unauthenticated/unprovisioned caller", async () => {
    vi.mocked(resolveTenant).mockRejectedValue(new NoAccessError());
    await expect(requireRole("viewer")).rejects.toThrow(NoAccessError);
  });
});

describe("hasRole (the render-time companion)", () => {
  const ctx = (role: "viewer" | "editor" | "admin") => ({
    role,
    tenantId: "t1",
    name: "T",
    userId: "u1",
    email: "someone@example.com",
    scope: { kind: "all" as const },
  });

  it("is true when the caller's role is sufficient", async () => {
    vi.mocked(resolveTenant).mockResolvedValue(ctx("editor"));
    expect(await hasRole("editor")).toBe(true);
    vi.mocked(resolveTenant).mockResolvedValue(ctx("admin"));
    expect(await hasRole("editor")).toBe(true);
  });

  it("is false for a viewer asked for suppress rights", async () => {
    vi.mocked(resolveTenant).mockResolvedValue(ctx("viewer"));
    expect(await hasRole(CAPABILITIES.suppress)).toBe(false);
  });

  // Unlike requireRole, this one must never throw: it is called while rendering,
  // where an exception would take the whole page down instead of hiding a control.
  it("is false rather than throwing for an unresolvable caller", async () => {
    vi.mocked(resolveTenant).mockRejectedValue(new NoAccessError());
    expect(await hasRole("viewer")).toBe(false);
  });
});
