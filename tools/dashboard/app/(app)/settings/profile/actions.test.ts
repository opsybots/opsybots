// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const updateName = vi.fn();
const getName = vi.fn(async () => null as string | null);
const resolveTenant = vi.fn();
const changePassword = vi.fn();
const readAuthCookie = vi.fn();
const setTotpDisabled = vi.fn();
// Rest-typed so assertions below can index into mock.calls.
const recordFor = vi.fn(async (..._args: unknown[]) => undefined);

vi.mock("@/lib/tenancy/users-repo", () => ({
  getUsersRepo: () => ({ updateName, getName }),
}));
vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: () => resolveTenant(),
}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));
vi.mock("@/lib/auth/cognito", () => ({
  changePassword: (...a: unknown[]) => changePassword(...a),
  getMfaStatus: vi.fn(),
  setTotpDisabled: (...a: unknown[]) => setTotpDisabled(...a),
}));
vi.mock("@/lib/auth/cookies", () => ({
  readAuthCookie: (...a: unknown[]) => readAuthCookie(...a),
}));
// Fully replaced, not spread from the real module: gate.ts imports @/lib/auth/rbac at module scope,
// which reaches the tenancy database. auditBestEffort's stub mirrors the real
// swallow-on-failure behavior so the tests below can exercise it.
vi.mock("@/lib/audit/gate", () => ({
  recordFor: (...a: unknown[]) => recordFor(...a),
  auditBestEffort: async (_action: string, write: () => Promise<void>) => {
    try {
      await write();
    } catch {
      /* mirrors the real helper: swallow, never let this break the caller's own effect */
    }
  },
}));

import { updateDisplayName, changeMyPassword, disableMyTotp } from "./actions";

beforeEach(() => {
  vi.clearAllMocks();
  resolveTenant.mockResolvedValue({
    tenantId: "t-1",
    userId: "u-1",
    email: "a@example.com",
    role: "viewer",
  });
  readAuthCookie.mockResolvedValue("access-token");
});

describe("updateDisplayName", () => {
  it("saves a valid trimmed name for the current user", async () => {
    getName.mockResolvedValue("Old Name");
    const r = await updateDisplayName("  Jane Doe  ");
    expect(r).toEqual({ ok: true });
    expect(updateName).toHaveBeenCalledWith("u-1", "Jane Doe");
    expect(recordFor).toHaveBeenCalledTimes(1);
    expect(recordFor.mock.calls[0]![1]).toBe("profile.name_changed");
    expect(recordFor.mock.calls[0]![2]).toBe("success");
    expect(recordFor.mock.calls[0]![3]).toMatchObject({
      type: "user",
      id: "u-1",
      label: "Jane Doe",
    });
    expect(recordFor.mock.calls[0]![4]).toEqual({ from: "Old Name" });
  });

  it("rejects an empty name without writing", async () => {
    const r = await updateDisplayName("   ");
    expect(r.ok).toBe(false);
    expect(updateName).not.toHaveBeenCalled();
    expect(recordFor).not.toHaveBeenCalled();
  });

  it("rejects a name over 80 characters without writing", async () => {
    const r = await updateDisplayName("a".repeat(81));
    expect(r.ok).toBe(false);
    expect(updateName).not.toHaveBeenCalled();
  });

  // The audit write follows a DB write that already committed, so a failure there must not be
  // reported to the user as their name change having failed.
  it("still reports success when the audit write fails", async () => {
    recordFor.mockRejectedValueOnce(new Error("db down"));
    const r = await updateDisplayName("Jo");
    expect(r).toEqual({ ok: true });
    expect(updateName).toHaveBeenCalledWith("u-1", "Jo");
  });
});

describe("changeMyPassword", () => {
  it("changes the password with the session's access token", async () => {
    changePassword.mockResolvedValue(undefined);
    const r = await changeMyPassword("OldPassword123", "NewPassword456");
    expect(r).toEqual({ ok: true });
    expect(changePassword).toHaveBeenCalledWith("access-token", "OldPassword123", "NewPassword456");
    expect(recordFor).toHaveBeenCalledTimes(1);
    expect(recordFor.mock.calls[0]![1]).toBe("auth.password_changed");
    expect(recordFor.mock.calls[0]![2]).toBe("success");
  });

  // Cognito already changed the password by this point, so a failing audit write must not turn
  // a successful change into a reported failure.
  it("still reports success when the audit write fails", async () => {
    changePassword.mockResolvedValue(undefined);
    recordFor.mockRejectedValueOnce(new Error("db down"));
    const r = await changeMyPassword("OldPassword123", "NewPassword456");
    expect(r).toEqual({ ok: true });
  });

  it("rejects a short new password without calling Cognito", async () => {
    const r = await changeMyPassword("OldPassword123", "short");
    expect(r.ok).toBe(false);
    expect(changePassword).not.toHaveBeenCalled();
  });

  it("explains a wrong current password", async () => {
    changePassword.mockRejectedValue(Object.assign(new Error("x"), { name: "NotAuthorizedException" }));
    const r = await changeMyPassword("WrongPassword1", "NewPassword456");
    expect(r).toEqual({ ok: false, message: "That current password is not right." });
  });

  it("explains a password the pool policy rejects", async () => {
    changePassword.mockRejectedValue(Object.assign(new Error("x"), { name: "InvalidPasswordException" }));
    const r = await changeMyPassword("OldPassword123", "NewPassword456");
    expect(r.ok).toBe(false);
    expect(r).toMatchObject({ message: expect.stringContaining("12 characters") });
  });

  it("tells the user to sign in again when the session has expired", async () => {
    readAuthCookie.mockResolvedValue(null);
    const r = await changeMyPassword("OldPassword123", "NewPassword456");
    expect(r).toEqual({ ok: false, message: "Your session has expired. Sign in again, then retry." });
    expect(changePassword).not.toHaveBeenCalled();
  });
});

describe("disableMyTotp", () => {
  it("disables TOTP with the session's access token", async () => {
    setTotpDisabled.mockResolvedValue(undefined);
    const r = await disableMyTotp();
    expect(r).toEqual({ ok: true });
    expect(setTotpDisabled).toHaveBeenCalledWith("access-token");
    expect(recordFor).toHaveBeenCalledTimes(1);
    expect(recordFor.mock.calls[0]![1]).toBe("auth.mfa_disabled");
    expect(recordFor.mock.calls[0]![2]).toBe("success");
  });

  it("tells the user to sign in again when the session has expired", async () => {
    readAuthCookie.mockResolvedValue(null);
    const r = await disableMyTotp();
    expect(r.ok).toBe(false);
    expect(setTotpDisabled).not.toHaveBeenCalled();
  });

  it("reports a failure rather than claiming success", async () => {
    setTotpDisabled.mockRejectedValue(new Error("boom"));
    const r = await disableMyTotp();
    expect(r).toEqual({ ok: false, message: "Could not turn off two-factor. Try again." });
  });
});
