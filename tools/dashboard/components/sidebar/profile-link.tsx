// SPDX-License-Identifier: Apache-2.0
"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { cn } from "@/lib/utils";
import { isActive } from "@/lib/nav/is-active";
import { PROFILE_HREF } from "@/lib/nav/config";
import { avatarInitial } from "@/lib/users/display-name";

/** The signed-in identity at the foot of the rail, doubling as the Profile link.
 *
 *  Carries an initial disc rather than a nav icon, deliberately: every other row in the rail is a
 *  DESTINATION and takes a glyph naming it, while this row is a PERSON. An avatar reads as
 *  identity at a glance where a generic user glyph would just make this the tenth nav row, which
 *  is the weight this component has always been written to avoid.
 *
 *  The 20px disc with gap-2 is arithmetic, not taste: it puts the label at 8 + 20 + 8 = 36px,
 *  exactly where a nav row's 18px icon with gap-2.5 puts its own (8 + 18 + 10). A 24px disc read
 *  better in isolation and left the name 6px right of "Help & requests" directly above it and
 *  "Sign out" directly below, which is a ragged edge on three consecutive rows. Change either
 *  number and the other has to move with it. */
export function ProfileLink({ label }: { label: string }) {
  const pathname = usePathname();
  const active = isActive(pathname, PROFILE_HREF);

  return (
    <Link
      href={PROFILE_HREF}
      aria-current={active ? "page" : undefined}
      className={cn(
        "flex items-center gap-2 rounded-md px-2 py-1.5 text-sm font-medium",
        active
          ? "bg-sidebar-active-bg text-sidebar-active-fg"
          : "text-sidebar-fg-strong hover:bg-sidebar-hover",
      )}
    >
      {/* aria-hidden: the name beside it already says who this is, so a screen reader
          announcing the letter first would only stutter it. */}
      <span
        aria-hidden
        className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-sidebar-muted text-[0.625rem] font-bold text-sidebar-fg-strong"
      >
        {avatarInitial(label)}
      </span>
      <span className="truncate">{label}</span>
    </Link>
  );
}
