// SPDX-License-Identifier: Apache-2.0
import type { PracticeStatus } from "@/lib/practices";
import { cn } from "@/lib/utils";

/**
 * The checklist mark in front of a practice. A practice is worded as the thing that should be true
 * ("GuardDuty is enabled..."), so a gap needs a cross in front of it: beside a coloured dot the
 * line read as good news. Shape carries the status, colour repeats it.
 *
 * Only a gap is red. "Not verified" is an open question, so it is hollow, and "Accepted" is a
 * decision somebody made, so it is neutral: the same rule the ring's own colours follow.
 */
const MARK: Record<PracticeStatus, { className: string; ring?: boolean; path: string }> = {
  gap: { className: "bg-status-risk text-surface", path: "M5.5 5.5l5 5M10.5 5.5l-5 5" },
  in_place: { className: "bg-status-healthy text-surface", path: "M4.75 8.25l2.25 2.25 4.25-4.75" },
  accepted: { className: "bg-status-idle text-fg", path: "M5 8h6" },
  not_verified: {
    className: "text-fg-faint",
    ring: true,
    path: "M6.2 6.3c.2-1 .9-1.6 1.9-1.6 1.1 0 1.9.7 1.9 1.6 0 1.3-1.9 1.4-1.9 2.7M8.1 11.2v.1",
  },
  not_checked: { className: "text-fg-faint", ring: true, path: "" },
};

export function PracticeMark({ status, className }: { status: PracticeStatus; className?: string }) {
  const m = MARK[status];
  return (
    <span aria-hidden className={cn("inline-flex h-4 w-4 shrink-0 rounded-full", m.className, className)}>
      <svg viewBox="0 0 16 16" className="h-full w-full" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
        {m.ring ? <circle cx="8" cy="8" r="7.25" strokeWidth="1.25" /> : null}
        {m.path ? <path d={m.path} /> : null}
      </svg>
    </span>
  );
}
