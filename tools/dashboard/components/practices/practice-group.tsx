// SPDX-License-Identifier: Apache-2.0
import { PracticeRowItem } from "./practice-row";
import { PracticeSummary } from "./practice-summary";
import { splitGroupRows, summarizePractices, type PracticeGroup } from "@/lib/practices";
import type { PracticeView } from "@/lib/practice-filter";

/**
 * A pillar's practices, with the actionable minority leading.
 *
 * Gaps and unverified rows render in full; everything else collapses behind one disclosure line
 * whose label is composed from THAT set's own counts, so it names what it is hiding rather than
 * rounding to the largest bucket. The evidence stays one click away, which is what makes the score
 * credible: this page shows what is going right as well as what is not (spec section 2).
 *
 * In a FILTERED view the rows render flat. The reader already narrowed the set, so collapsing
 * inside "No gaps found" would hide exactly what they asked to see.
 */
export function PracticeGroupCard({
  group,
  outdatedAgents,
  view = "all",
}: {
  group: PracticeGroup;
  outdatedAgents?: ReadonlySet<string>;
  view?: PracticeView;
}) {
  const { open, collapsed } =
    view === "all" ? splitGroupRows(group.rows) : { open: group.rows, collapsed: [] };

  return (
    <section className="rounded-2xl border border-line bg-surface p-5 shadow-xs">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3">
        <h2 className="text-sm font-bold tracking-tight text-fg">{group.label}</h2>
        {/* Counts the rows THIS CARD holds, never the split halves, so in the All view it
            describes the whole pillar and in a filtered view it captions what is shown. The
            account-wide numbers live in the page header's ring, which is built from the complete
            set precisely so a filter cannot move them. */}
        <PracticeSummary counts={group.counts} />
      </div>
      <div className="mt-3">
        {open.map((row) => (
          <PracticeRowItem key={row.id} row={row} outdatedAgents={outdatedAgents} />
        ))}
      </div>
      {collapsed.length > 0 ? (
        <details className="group/disclosure mt-3 border-t border-line pt-2.5">
          <summary className="flex cursor-pointer list-none items-center gap-1.5 py-1 text-fg-faint hover:text-fg-muted [&::-webkit-details-marker]:hidden">
            <span
              aria-hidden="true"
              className="transition-transform group-open/disclosure:rotate-90"
            >
              &rsaquo;
            </span>
            <PracticeSummary
              counts={summarizePractices(collapsed)}
              className="text-xs font-medium"
            />
          </summary>
          <div className="mt-1">
            {collapsed.map((row) => (
              <PracticeRowItem key={row.id} row={row} outdatedAgents={outdatedAgents} />
            ))}
          </div>
        </details>
      ) : null}
    </section>
  );
}
