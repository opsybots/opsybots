// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { PRACTICE_VIEWS, type PracticeView } from "@/lib/practice-filter";
import { cn } from "@/lib/utils";

/**
 * The three views, as a real segmented control. It was 12px plain text (spec section 2).
 *
 * Each names how many practices it holds, so the choice can be made without trying it.
 *
 * Links, not buttons: the view is server state, so a filtered page stays shareable and
 * bookmarkable and this needs no client component. Visual idiom matches components/mode-toggle.tsx.
 */
export function PracticeFilter({
  active,
  counts,
}: {
  active: PracticeView;
  counts: Record<PracticeView, number>;
}) {
  return (
    <nav className="inline-flex rounded-lg border border-line bg-surface-2 p-0.5 text-xs font-semibold">
      {PRACTICE_VIEWS.map((v) => (
        <Link
          key={v.id}
          href={v.href}
          // aria-current, not colour alone: the active segment has to be announced, not merely
          // shaded, and this is a list of links rather than a set of pressed buttons.
          aria-current={v.id === active ? "page" : undefined}
          className={cn(
            // Stacked on a phone, where the three side by side are wider than the card.
            "inline-flex flex-col items-center whitespace-nowrap rounded-md px-2.5 py-1.5 sm:flex-row sm:gap-1.5",
            v.id === active ? "bg-accent text-accent-fg" : "text-fg-muted hover:text-fg",
          )}
        >
          {v.label}
          <span className="font-medium tabular-nums opacity-75">{counts[v.id]}</span>
        </Link>
      ))}
    </nav>
  );
}
