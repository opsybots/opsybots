// SPDX-License-Identifier: Apache-2.0
import type { EnsureInstallResult } from "./bootstrap";
import { INSTALL_TENANT_ID } from "./constants";

/**
 * The pure half of `pnpm run install:bootstrap` (scripts/install-bootstrap.ts): reading its flags
 * and saying what a run did. Kept apart from the script so both are tested with no database and no
 * Cognito; the script only wires them to ensureInstall.
 */
export interface BootstrapArgs {
  organizationName: string;
  adminEmail: string;
}

export const BOOTSTRAP_USAGE =
  'Usage: pnpm run install:bootstrap --org "<organization name>" --admin-email <email>';

/**
 * Reads --org and --admin-email. Throws the usage line when either is missing or has no value.
 */
export function parseBootstrapArgs(argv: readonly string[]): BootstrapArgs {
  const flag = (name: string): string | undefined => {
    const i = argv.indexOf(name);
    const value = i >= 0 ? argv[i + 1] : undefined;
    return value && !value.startsWith("--") ? value : undefined;
  };
  const organizationName = flag("--org");
  const adminEmail = flag("--admin-email");
  if (!organizationName || !adminEmail) throw new Error(BOOTSTRAP_USAGE);
  return { organizationName, adminEmail };
}

/** One line per step: ✓ for what this run changed, • for what was already in place. */
export function describeInstall(result: EnsureInstallResult, adminEmail: string): string[] {
  const email = adminEmail.trim().toLowerCase();
  const { admin } = result;
  return [
    result.tenantCreated
      ? `✓ Created the organization (tenant ${INSTALL_TENANT_ID}).`
      : "• The organization already exists. Its name was left as it is.",
    admin.loginCreated
      ? `✓ Created a Cognito login for ${email}. Cognito emailed them a temporary password.`
      : `• ${email} already has a Cognito login. No email was sent.`,
    admin.membershipCreated
      ? `✓ ${email} is now an admin.`
      : admin.previousRole !== "admin"
        ? `✓ Promoted ${email} from ${admin.previousRole} to admin.`
        : `• ${email} is already an admin.`,
  ];
}
