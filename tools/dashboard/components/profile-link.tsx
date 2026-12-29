// SPDX-License-Identifier: Apache-2.0
"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { NavIcon } from "@/components/sidebar/icons";
import { PROFILE_HREF } from "@/lib/nav/config";

/** The user menu's Profile row. A client component for one reason: following the link does not
 *  reload the page, so nothing else would close the menu behind it. */
export function ProfileLink({ className }: { className: string }) {
  const active = usePathname() === PROFILE_HREF;
  return (
    <Link
      href={PROFILE_HREF}
      aria-current={active ? "page" : undefined}
      onClick={(e) => e.currentTarget.closest<HTMLElement>("[popover]")?.hidePopover()}
      className={className}
    >
      <span className="text-fg-muted"><NavIcon name="profile" /></span>
      Profile
    </Link>
  );
}
