// SPDX-License-Identifier: Apache-2.0
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { RenameForm } from "./rename-form";

export const dynamic = "force-dynamic";

export default async function WorkspaceSettingsPage() {
  const { name, role } = await resolveTenant();
  // The workspace name reaches nothing but the sidebar: the weekly report names the connected
  // account, not the workspace (customer-edition spec 4.2).
  return (
    <div className="space-y-6">
      <header className="space-y-1 border-b border-line pb-5">
        <h2 className="text-base font-semibold text-fg">Workspace</h2>
        <p className="max-w-prose text-sm text-fg-muted">Your workspace name.</p>
      </header>

      {role === "admin" ? (
        <RenameForm initial={name} hint="Shown in the sidebar." />
      ) : (
        <div className="space-y-1">
          <div className="text-sm font-medium text-fg">Workspace name</div>
          <p className="text-sm text-fg-muted">{name}</p>
          <p className="text-xs text-fg-muted">Only an admin can rename this workspace.</p>
        </div>
      )}
    </div>
  );
}
