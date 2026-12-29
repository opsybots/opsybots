// SPDX-License-Identifier: Apache-2.0
import type { SeverityCounts } from "@/lib/schema/findings";
import { lesserCount } from "@/lib/pillars";
import { cn } from "@/lib/utils";

/**
 * One mark per finding, critical and high only.
 *
 * This replaces a 100% stacked bar whose length was normalised to each card's own total, so a
 * pillar with 10 findings and one with 3 both rendered full width. Here a mark is a fixed 9px
 * that shrinks only when the row would overflow, so length is real information at low counts and
 * saturates only when the count genuinely is large.
 *
 * Restricting marks to critical and high matches rules the codebase already enforces:
 * `deriveAgentStatus` counts only those two toward risk, and the agents' own
 * `build_check_results` filters info out of pass/fail entirely. It also keeps the count low
 * enough to stay countable: 52 findings can be 15 marks.
 */

export function severitySummaryLine(counts: SeverityCounts): string {
  const parts: string[] = [];
  if (counts.critical > 0) parts.push(`${counts.critical} critical`);
  if (counts.high > 0) parts.push(`${counts.high} high`);
  const lesser = lesserCount(counts);
  if (lesser > 0) parts.push(`${lesser} medium or low`);
  // On its own, never in with the others: no "N findings" count includes these (openCount).
  if (counts.info > 0) parts.push(`${counts.info} informational`);
  return parts.join(" · ");
}

const MARK = "h-3 min-w-[2px] shrink basis-[9px] rounded-sm";

export function SeverityMarks({
  counts,
  clear,
  className,
}: {
  counts: SeverityCounts;
  /**
   * Whether this card is genuinely clear. REQUIRED, and the caller's own status is the only thing
   * that can answer it: counts alone cannot tell a clean run from a failed one (both report zero
   * criticals and highs), from an agent that has never run, or from a pillar whose agents have not
   * all run. There is deliberately no counts-only `isClear(counts)` to default to: it would make
   * exactly that claim.
   */
  clear: boolean;
  className?: string;
}) {
  const summary = severitySummaryLine(counts);

  return (
    <div className={className}>
      {clear ? (
        // Deliberately EMPTY, not a green band. The band read as a heavy block on an otherwise
        // calm card, and it was the fourth thing on that card saying "clear" after the status
        // dot, the tinted background and the check badge. The height is kept so a clear card and
        // a busy one stay on the same vertical rhythm in the grid, and `data-state` keeps the
        // clear branch observable to the tests that guard `clear` being explicit rather than
        // derived from counts.
        <div className="h-3" data-state="clear" aria-hidden />
      ) : (
        // As tall as a mark with none to draw, for the same rhythm.
        <div className="flex min-h-3 w-full gap-0.5">
          {Array.from({ length: counts.critical }, (_, i) => (
            <span key={`c${i}`} className={cn(MARK, "bg-sev-critical")} />
          ))}
          {Array.from({ length: counts.high }, (_, i) => (
            <span key={`h${i}`} className={cn(MARK, "bg-sev-high")} />
          ))}
        </div>
      )}
      {summary ? <p className="mt-1.5 text-xs text-fg-faint">{summary}</p> : null}
    </div>
  );
}
