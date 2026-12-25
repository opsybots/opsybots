// SPDX-License-Identifier: Apache-2.0
import { Suspense } from "react";
import { Brand } from "./brand";
import { NavGroup } from "./nav-group";
import { NavItem } from "./nav-item";
import { ThemeToggle } from "@/components/theme-toggle";
import { ModeToggle } from "@/components/mode-toggle";
import { WorkspaceSlot, AccountSwitcherSlot, UserMenu, ManageNav } from "@/components/sidebar-extras";
import { MONITOR_ITEMS, SUPPORT_ITEM } from "@/lib/nav/config";

export function Sidebar() {
  return (
    <div className="flex h-full flex-col gap-1 px-3 py-4">
      <div className="flex items-center justify-between gap-2 px-2 text-sidebar-fg-strong">
        <Brand />
        {/* Toggles live in the desktop top bar; keep them in the mobile drawer only. */}
        <ThemeToggle className="md:hidden" />
      </div>

      <Suspense fallback={null}>
        <div className="mt-3 px-1">
          <WorkspaceSlot />
        </div>
      </Suspense>

      <Suspense fallback={null}>
        <div className="mt-1.5 px-1">
          <AccountSwitcherSlot />
        </div>
      </Suspense>

      <div className="mt-2 px-1 md:hidden">
        <ModeToggle />
      </div>

      <nav className="mt-4 flex flex-col">
        <NavGroup>
          {MONITOR_ITEMS.map(({ key, ...item }) => (
            <NavItem key={key} {...item} />
          ))}
        </NavGroup>

        {/* Set the account / session cluster apart from the read surfaces. */}
        <div className="my-4 border-t border-sidebar-line" />

        <div className="flex flex-col gap-3">
          <Suspense fallback={null}>
            <ManageNav />
          </Suspense>
          {/* Help and the identity block share ONE cluster. The gap-3 on the parent is cluster
              separation, and Help is a single row rather than a cluster, so as a direct child it
              took that whitespace on both sides and read as an orphan floating between Settings
              and the user's name. */}
          <NavGroup>
            <NavItem
              key={SUPPORT_ITEM.key}
              label={SUPPORT_ITEM.label}
              href={SUPPORT_ITEM.href}
              icon={SUPPORT_ITEM.icon}
            />
            <Suspense fallback={null}>
              <UserMenu />
            </Suspense>
          </NavGroup>
        </div>
      </nav>
    </div>
  );
}
