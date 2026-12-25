// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, afterEach } from "vitest";
import { installAdminEmail, isInstallAdmin } from "./install-admin";

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("installAdminEmail", () => {
  it("is null when the variable is unset or blank", () => {
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", undefined);
    expect(installAdminEmail()).toBeNull();
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", "   ");
    expect(installAdminEmail()).toBeNull();
  });

  it("is trimmed and lower-cased", () => {
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", "  Owner@Example.COM ");
    expect(installAdminEmail()).toBe("owner@example.com");
  });

  it("is read on every call", () => {
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", "first@example.com");
    expect(installAdminEmail()).toBe("first@example.com");
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", "second@example.com");
    expect(installAdminEmail()).toBe("second@example.com");
  });
});

describe("isInstallAdmin", () => {
  it("matches case-insensitively and ignores surrounding space", () => {
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", "Owner@Example.com");
    expect(isInstallAdmin(" owner@EXAMPLE.com ")).toBe(true);
    expect(isInstallAdmin("someone@example.com")).toBe(false);
  });

  it("protects nobody when the variable is unset", () => {
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", undefined);
    expect(isInstallAdmin("owner@example.com")).toBe(false);
    expect(isInstallAdmin("")).toBe(false);
  });
});
