// SPDX-License-Identifier: Apache-2.0
import { Suspense } from "react";
import { Brand } from "./brand";
import { NavGroup } from "./nav-group";
import { NavItem } from "./nav-item";
import { ThemeToggle } from "@/components/theme-toggle";
import { ModeToggle } from "@/components/mode-toggle";
import { WorkspaceSlot, ManageNav } from "@/components/sidebar-extras";
import { MONITOR_ITEMS, SUPPORT_ITEM } from "@/lib/nav/config";

/**
 * Places only. What you are looking at (the AWS account) and who you are (profile, sign out) are in
 * the top bar, so every row here is somewhere to go. The one exception is the phone drawer's foot,
 * which holds the two view controls that do not fit in a phone's top bar.
 */
export function Sidebar() {
  return (
    <div className="flex min-h-full flex-col">
      {/* As tall as the top bar, so the two bottom borders are one line across the window. */}
      <div className="flex h-16 shrink-0 items-center border-b border-sidebar-line pl-5 pr-14 md:h-14 md:pr-5">
        <Brand>
          {/* Holds the line's height, so the product name does not move up when the name arrives. */}
          <Suspense fallback={<span className="h-4" />}>
            <WorkspaceSlot />
          </Suspense>
        </Brand>
      </div>

      <nav aria-label="Main" className="flex flex-1 flex-col gap-6 px-3 py-3">
        <NavGroup>
          {MONITOR_ITEMS.map(({ key, ...item }) => (
            <NavItem key={key} {...item} />
          ))}
        </NavGroup>

        <NavGroup className="mt-auto">
          <Suspense fallback={null}>
            <ManageNav />
          </Suspense>
          <NavItem label={SUPPORT_ITEM.label} href={SUPPORT_ITEM.href} icon={SUPPORT_ITEM.icon} />
        </NavGroup>
      </nav>

      <div className="flex shrink-0 items-center gap-2 border-t border-sidebar-line p-3 md:hidden">
        <ModeToggle />
        <ThemeToggle className="h-9 w-9" />
      </div>
    </div>
  );
}
