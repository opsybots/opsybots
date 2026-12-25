// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState } from "react";
import { cn } from "@/lib/utils";

type Tone = "default" | "amber" | "danger";

const shell: Record<Tone, string> = {
  default: "border-line",
  amber: "border-amber-300 dark:border-amber-900/60",
  danger: "border-red-300 dark:border-red-900/60",
};
const titleTone: Record<Tone, string> = {
  default: "text-fg",
  amber: "text-amber-900 dark:text-amber-200",
  danger: "text-red-700 dark:text-red-300",
};

/** A calm, collapsible action row (native <details>). Manages its own open state via onToggle so a
 *  parent re-render (e.g. a panel's form state changing) never snaps it back against a manual toggle. */
export function DisclosureRow({
  title,
  sublabel,
  tone = "default",
  defaultOpen = false,
  children,
}: {
  title: string;
  sublabel?: string;
  tone?: Tone;
  defaultOpen?: boolean;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <details
      open={open}
      onToggle={(e) => setOpen(e.currentTarget.open)}
      className={cn("group overflow-hidden rounded-xl border bg-surface shadow-xs", shell[tone])}
    >
      <summary className="flex cursor-pointer list-none items-center gap-2 px-4 py-3 hover:bg-surface-2/50 [&::-webkit-details-marker]:hidden">
        <span className={cn("flex-1 text-sm font-semibold", titleTone[tone])}>
          {title}
          {sublabel ? <span className="ml-1.5 font-normal text-fg-muted">· {sublabel}</span> : null}
        </span>
        <span className="text-fg-muted transition-transform group-open:rotate-90" aria-hidden>
          ›
        </span>
      </summary>
      <div className="border-t border-line-subtle px-4 py-4">{children}</div>
    </details>
  );
}
