// SPDX-License-Identifier: Apache-2.0
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { NoAccessError } from "@/lib/auth/errors";
import { makeAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { getDb } from "@/lib/tenancy/db";
import { kmsCrypto } from "@/lib/tenancy/crypto";
import { getSelectedAccountId } from "@/lib/multiaccount/selected";
import { AccountSwitcher } from "@/components/account-switcher";
import { NavGroup } from "@/components/sidebar/nav-group";
import { NavItem } from "@/components/sidebar/nav-item";
import { NavIcon } from "@/components/sidebar/icons";
import { ProfileLink } from "@/components/sidebar/profile-link";
import { PROFILE_HREF } from "@/lib/nav/config";
import { AccountChip } from "@/components/sidebar/account-chip";
import { WorkspaceLabel } from "@/components/workspace-label";
import { getSession } from "@/lib/auth/session";
import { getUsersRepo } from "@/lib/tenancy/users-repo";
import type { ViewerScope } from "@/lib/auth/viewer-scope";
import { appPath } from "@/lib/front-door";

/** Zone 0: workspace identity at the top of the rail, above the account switcher: a static name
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

/** Label for the zero-accounts `AccountChip`. Two empty states, and they mean different
 *  things to the person reading them: a scoped member has accounts in the tenant but none
 *  assigned to them, and everyone else genuinely has not connected an account at all. Pulled out
 *  as a pure function so it is testable without rendering the async server component around it
 *  (no DB, no session). */
export function emptyAccountChipLabel(scope: ViewerScope): string {
  if (scope.kind === "accounts") return "No accounts assigned";
  return "No account connected";
}

/** Zone ①: account context at the top of the rail. Interactive switcher when the
 *  tenant has connected accounts; otherwise a static chip (no accounts).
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
  // 2+ accounts → interactive switcher. Exactly one account → a static chip showing it
  // (nothing to switch between). Zero accounts → no-account chip.
  if (options.length > 1) {
    return <AccountSwitcher options={options} selected={selected} />;
  }
  if (options.length === 1) {
    return <AccountChip label={options[0]!.label} />;
  }
  // No connected accounts → a static context chip instead of a blank zone.
  return <AccountChip label={emptyAccountChipLabel(tenant.scope)} muted />;
}

/** Private "Manage" rail group: Connections (the connected-accounts surface — drill into a
 *  specific account's controls or connect a new one from there) plus Settings. Team is
 *  deliberately absent: it is reachable from the Settings hub.
 *
 *  Connections is hidden for viewers, who have no account-management controls, but Settings
 *  is shown to everyone: it holds profile and notifications, which a viewer needs.
 *  So a viewer sees a Settings-only group. Nothing renders for a session with no tenant. */
export async function ManageNav() {
  let tenant;
  try {
    tenant = await resolveTenant();
  } catch (e) {
    if (e instanceof NoAccessError) return null;
    throw e;
  }

  return (
    <NavGroup>
      {tenant.role !== "viewer" ? (
        <NavItem key="accounts" label="AWS Connections" href="/accounts" icon="connections" />
      ) : null}
      <NavItem
        key="settings"
        label="Settings"
        href="/settings"
        icon="settings"
        exclude={[PROFILE_HREF]}
      />
    </NavGroup>
  );
}

/** User/session actions (identity + Sign out). The identity IS the Profile link, so there is
 *  no separate Profile row; Settings lives in the Manage group above. Rendered within the
 *  account/session cluster just below Manage, the cluster's divider supplies the
 *  separation, so this group carries no border of its own. Sign out keeps the native
 *  form POST (CSRF-safe, works without JS). */
export async function UserMenu() {
  let label: string | null = null;
  try {
    const [{ userId }, session] = await Promise.all([resolveTenant(), getSession()]);
    // Falls back to the email: every pre-existing user has a NULL name until they
    // set one, so this fallback is load-bearing, not defensive padding.
    label = (await getUsersRepo().getName(userId)) ?? session?.email ?? null;
  } catch {
    label = null;
  }

  return (
    <div className="flex flex-col gap-0.5">
      {label ? <ProfileLink label={label} /> : null}
      <form action={appPath("/api/auth/signout")} method="post">
        <button
          type="submit"
          className="flex w-full items-center gap-2.5 rounded-md px-2 py-1.5 text-left text-sm text-sidebar-fg hover:bg-sidebar-hover hover:text-sidebar-fg-strong"
        >
          <NavIcon name="signout" />
          Sign out
        </button>
      </form>
    </div>
  );
}
