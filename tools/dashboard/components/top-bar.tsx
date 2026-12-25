// SPDX-License-Identifier: Apache-2.0
"use client";

import { usePathname } from "next/navigation";
import { ThemeToggle } from "@/components/theme-toggle";
import { ModeToggle } from "@/components/mode-toggle";
import { titleForPath } from "@/lib/nav/title";

/** Desktop top bar: the current section title on the left, theme + density toggles on
 *  the right (relocated here from the rail). Hidden on mobile, where the rail drawer
 *  still carries the toggles. Sticky so it frames the content while scrolling. */
export function TopBar() {
  const pathname = usePathname();
  return (
    <header className="sticky top-0 z-20 hidden items-center justify-between gap-4 border-b border-line bg-surface px-6 py-3 md:flex">
      <h1 className="text-base font-semibold text-fg">{titleForPath(pathname)}</h1>
      <div className="flex items-center gap-2">
        <ModeToggle variant="bar" />
        <ThemeToggle variant="bar" />
      </div>
    </header>
  );
}
