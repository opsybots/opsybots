// SPDX-License-Identifier: Apache-2.0
import { cn } from "@/lib/utils";

/**
 * Sits where a busy card puts its finding count, so a grid of six stays rhythmically even whether
 * the pillars are healthy or not. A solid disc rather than an outline for exactly that reason: it
 * has to carry the visual weight of the bold number it replaces.
 */
export function ClearBadge({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 28 28"
      className={cn("h-7 w-7 shrink-0", className)}
      role="img"
      aria-label="Nothing critical or high"
    >
      <circle cx="14" cy="14" r="14" className="fill-status-healthy" />
      <path
        d="M8 14.4l4 4L20 10"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.6"
        strokeLinecap="round"
        strokeLinejoin="round"
        className="text-surface"
      />
    </svg>
  );
}
