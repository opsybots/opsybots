// SPDX-License-Identifier: Apache-2.0
import "server-only";

/**
 * The install admin (spec 4.4): the person the stack's AdminEmail parameter names. The install
 * template passes the same address to the app as OPSYBOTS_INSTALL_ADMIN_EMAIL, and /members labels
 * them "Install admin, set by the stack" and refuses to remove or demote them, because the next
 * stack update would put them back with nothing on the page to explain it. Changing the install
 * admin means changing the parameter.
 *
 * Read on every call, so a test can stub it. Unset or blank (local development) protects nobody.
 * This only answers who the person is.
 */
const INSTALL_ADMIN_EMAIL_ENV = "OPSYBOTS_INSTALL_ADMIN_EMAIL";

/** OPSYBOTS_INSTALL_ADMIN_EMAIL, trimmed and lower-cased; null if unset or blank. */
export function installAdminEmail(): string | null {
  const raw = process.env[INSTALL_ADMIN_EMAIL_ENV]?.trim().toLowerCase();
  return raw ? raw : null;
}

/** Whether `email` is the install admin's, compared case-insensitively. */
export function isInstallAdmin(email: string): boolean {
  const admin = installAdminEmail();
  return admin !== null && email.trim().toLowerCase() === admin;
}
