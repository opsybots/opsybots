// SPDX-License-Identifier: Apache-2.0
"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { cn } from "@/lib/utils";
import { isActive } from "@/lib/nav/is-active";
import { NavIcon } from "./icons";
import type { NavItemDef } from "@/lib/nav/config";

export function NavItem({
  label,
  href,
  icon,
  disabled,
  exclude,
  match,
  nested,
}: NavItemDef & { nested?: boolean }) {
  const pathname = usePathname();
  const base = cn(
    "flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm",
    nested && "pl-9 text-[0.8125rem]",
  );

  // Planned destination: dimmed, non-interactive, with a "soon" badge.
  if (disabled) {
    return (
      <span className={cn(base, "cursor-default text-sidebar-muted")}>
        {icon && <NavIcon name={icon} />}
        <span className="flex-1">{label}</span>
        <span className="rounded-sm border border-sidebar-line px-1 text-[0.625rem] uppercase tracking-wide">
          soon
        </span>
      </span>
    );
  }

  // No href: a non-interactive group label (e.g. the "Agents" parent).
  if (!href) {
    return (
      <span className={cn(base, "cursor-default text-sidebar-fg")}>
        {icon && <NavIcon name={icon} />}
        <span>{label}</span>
      </span>
    );
  }

  const active = isActive(pathname, href, { exclude, match });
  return (
    <Link
      href={href}
      aria-current={active ? "page" : undefined}
      className={cn(
        base,
        active
          ? "bg-sidebar-active-bg font-medium text-sidebar-active-fg"
          : "text-sidebar-fg hover:bg-sidebar-hover hover:text-sidebar-fg-strong",
      )}
    >
      {icon && <NavIcon name={icon} />}
      <span>{label}</span>
    </Link>
  );
}
