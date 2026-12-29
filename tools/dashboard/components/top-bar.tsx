// SPDX-License-Identifier: Apache-2.0
import { Suspense } from "react";
import { ThemeToggle } from "@/components/theme-toggle";
import { ModeToggle } from "@/components/mode-toggle";
import { PageTitle } from "@/components/page-title";
import { MenuButton } from "@/components/sidebar/app-nav";
import { AccountSwitcherSlot, UserMenu } from "@/components/sidebar-extras";

/**
 * The top bar: which page, of which AWS account, on the left; how to show it and who is signed in
 * on the right. The account sits beside the title because it decides what every page under it
 * shows, and the bar stays put while the page scrolls.
 *
 * Below `lg` the account goes under the title, because a long title beside it left no room for its
 * name. On a phone the two view controls are at the foot of the drawer instead.
 *
 * The heights are fixed (`h-16`, `md:h-14`): the rail's brand block matches them, `UserMenu`'s panel
 * hangs from them, and `globals.css` keeps a scrolled-to element clear of them.
 */
export function TopBar() {
  return (
    <header className="sticky top-0 z-20 flex h-16 shrink-0 items-center gap-1 border-b border-line bg-surface px-4 md:h-14 md:gap-4 md:px-6">
      <MenuButton />
      <div className="flex min-w-0 flex-1 flex-col lg:flex-row lg:items-center lg:gap-4">
        <PageTitle />
        {/* Holds the row's height where it is under the title. */}
        <Suspense fallback={<span className="h-7 lg:hidden" />}>
          <AccountSwitcherSlot />
        </Suspense>
      </div>
      <div className="hidden items-center gap-2 md:flex">
        <ModeToggle variant="bar" />
        <ThemeToggle variant="bar" />
      </div>
      <Suspense fallback={<span className="h-8 w-8 shrink-0" />}>
        <UserMenu />
      </Suspense>
    </header>
  );
}
