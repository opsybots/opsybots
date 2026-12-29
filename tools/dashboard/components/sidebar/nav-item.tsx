// SPDX-License-Identifier: Apache-2.0
"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { cn } from "@/lib/utils";
import { isActive } from "@/lib/nav/is-active";
import { NavIcon } from "./icons";
import type { NavItemDef } from "@/lib/nav/config";

/** One place in the rail. The icon stays quieter than the label until the row is the current page,
 *  where it takes the brand teal: one lit mark says where you are without a loud block of colour. */
export function NavItem({ label, href, icon, match }: Omit<NavItemDef, "key">) {
  const active = isActive(usePathname(), href, { match });
  return (
    <Link
      href={href}
      aria-current={active ? "page" : undefined}
      className={cn(
        "group flex items-center gap-2.5 rounded-md px-2 py-3 text-sm transition-colors md:py-2",
        active
          ? "bg-sidebar-active-bg font-medium text-sidebar-fg-strong"
          : "text-sidebar-fg hover:bg-sidebar-hover hover:text-sidebar-fg-strong",
      )}
    >
      <span className={active ? "text-sidebar-active-fg" : "text-sidebar-muted group-hover:text-sidebar-fg"}>
        <NavIcon name={icon} />
      </span>
      <span>{label}</span>
    </Link>
  );
}
