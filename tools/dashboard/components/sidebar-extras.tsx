// SPDX-License-Identifier: Apache-2.0
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { NoAccessError } from "@/lib/auth/errors";
import { makeAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { getDb } from "@/lib/tenancy/db";
import { kmsCrypto } from "@/lib/tenancy/crypto";
import { getSelectedAccountId } from "@/lib/multiaccount/selected";
import { AccountSwitcher } from "@/components/account-switcher";
import { NavItem } from "@/components/sidebar/nav-item";
import { AccountLabel } from "@/components/account-label";
import { UserMenuPanel } from "@/components/user-menu";
import { WorkspaceLabel } from "@/components/workspace-label";
import { getSession } from "@/lib/auth/session";
import { getUsersRepo } from "@/lib/tenancy/users-repo";
import type { ViewerScope } from "@/lib/auth/viewer-scope";

/** The workspace's name, under the product name at the top of the rail: a static name
 *  (which is how the workspace name becomes visible at all); no session or no membership renders
 *  nothing. */
export async function WorkspaceSlot() {
  let tenant;
  try {
    tenant = await resolveTenant();
  } catch (e) {
    if (e instanceof NoAccessError) return null;
    throw e;
  }
  return <WorkspaceLabel name={tenant.name} />;
}

/** Label for the top bar when there is no account. Two empty states, and they mean different
 *  things to the person reading them: a scoped member has accounts in the tenant but none
 *  assigned to them, and everyone else genuinely has not connected an account at all. Pulled out
 *  as a pure function so it is testable without rendering the async server component around it
 *  (no DB, no session). */
export function emptyAccountLabel(scope: ViewerScope): string {
  if (scope.kind === "accounts") return "No accounts assigned";
  return "No account connected";
}

/** The AWS account the page is about, in the top bar beside its title: a switcher when there are
 *  accounts to switch between, plain text when there is one or none.
 *  Renders nothing only when there is no session. */
export async function AccountSwitcherSlot() {
  let tenant;
  try {
    tenant = await resolveTenant();
  } catch (e) {
    if (e instanceof NoAccessError) return null;
    throw e;
  }
  const repo = makeAccountsRepo({ db: getDb(), crypto: kmsCrypto });
  const [options, selected] = await Promise.all([
    repo.listOptionsForTenant(tenant.tenantId, tenant.scope),
    getSelectedAccountId(),
  ]);
  if (options.length > 1) {
    return <AccountSwitcher options={options} selected={selected} />;
  }
  if (options.length === 1) {
    return <AccountLabel label={options[0]!.label} />;
  }
  return <AccountLabel label={emptyAccountLabel(tenant.scope)} />;
}

/** The role-aware rows of the rail's lower cluster: Connections (the connected-accounts surface — drill into a
 *  specific account's controls or connect a new one from there) plus Settings. Team is
 *  deliberately absent: it is reachable from the Settings hub.
 *
 *  Connections is hidden for viewers, who have no account-management controls, but Settings
 *  is shown to everyone: it holds profile and notifications, which a viewer needs.
 *  So a viewer sees Settings only. Nothing renders for a session with no tenant. */
export async function ManageNav() {
  let tenant;
  try {
    tenant = await resolveTenant();
  } catch (e) {
    if (e instanceof NoAccessError) return null;
    throw e;
  }

  return (
    <>
      {tenant.role !== "viewer" ? (
        <NavItem label="AWS Connections" href="/accounts" icon="connections" />
      ) : null}
      <NavItem label="Settings" href="/settings" icon="settings" />
    </>
  );
}

/** The signed-in person's menu, at the right of the top bar. A name or session that cannot be read
 *  still leaves the menu, because Sign out is in it. */
export async function UserMenu() {
  let label: string | null = null;
  let email: string | null = null;
  try {
    const [{ userId }, session] = await Promise.all([resolveTenant(), getSession()]);
    email = session?.email ?? null;
    // Falls back to the email: every pre-existing user has a NULL name until they
    // set one, so this fallback is load-bearing, not defensive padding.
    label = (await getUsersRepo().getName(userId)) ?? email;
  } catch {
    label = null;
  }
  return <UserMenuPanel label={label} email={email} />;
}
