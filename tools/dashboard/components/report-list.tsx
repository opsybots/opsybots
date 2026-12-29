// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { formatUsdMonthly } from "@/lib/format";
import type { ReportListItem } from "@/lib/report-history";
import { cn } from "@/lib/utils";
import { weekLabelOf } from "@/lib/week";

/** "4 fewer", "5 more", or null when nothing moved or there is no earlier report to compare with. */
export function changeLabel(change: number | null): string | null {
  if (change === null || change === 0) return null;
  return `${Math.abs(change)} ${change < 0 ? "fewer" : "more"}`;
}

/** One count, in its severity's colour when there is something to count. */
function Count({ n, word, className }: { n: number; word: string; className: string }) {
  if (n === 0) return null;
  return (
    <>
      <span aria-hidden className={cn("mr-1.5 inline-block h-2.5 w-2.5 rounded-xs", className)} />
      <span className="font-semibold text-fg">{n}</span> {word}
    </>
  );
}

/**
 * Every archived week as one table-like list, newest first. Each line reads across: what was open,
 * how that moved since the report before it, and what the report said.
 */
export function ReportList({ items }: { items: ReportListItem[] }) {
  if (items.length === 0) {
    return (
      <div className="rounded-xl border border-line bg-surface p-8 text-center text-sm text-fg-muted">
        <p className="font-medium text-fg">No reports yet</p>
        <p className="mt-1">Your first report is generated after the next weekly scan.</p>
      </div>
    );
  }

  // The year only where it differs from the newest report's, so a year's end is not ambiguous.
  const year = items[0]!.snapshotDate.slice(0, 4);
  return (
    <section aria-labelledby="all-reports" className="space-y-2">
      <h2 id="all-reports" className="text-sm font-semibold text-fg">
        All reports
      </h2>
      <ul className="divide-y divide-line-subtle overflow-hidden rounded-xl border border-line bg-surface shadow-xs">
        {items.map((it) => {
          const change = changeLabel(it.change);
          const own = it.snapshotDate.slice(0, 4);
          return (
            <li key={it.snapshotDate}>
              <Link
                href={`/reports/${it.snapshotDate}`}
                className="flex flex-wrap items-baseline gap-x-4 gap-y-1 px-5 py-3 text-sm text-fg-muted transition-colors hover:bg-surface-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent lg:grid lg:grid-cols-[11.5rem_5.5rem_4.5rem_4.5rem_8.5rem_1fr]"
              >
                <span className="w-full font-medium text-fg lg:w-auto">
                  {weekLabelOf(it.snapshotDate)}
                  {own === year ? null : `, ${own}`}
                </span>
                <span className="whitespace-nowrap tabular-nums empty:hidden lg:empty:block">
                  <Count n={it.criticals} word="critical" className="bg-trend-critical" />
                </span>
                <span className="whitespace-nowrap tabular-nums empty:hidden lg:empty:block">
                  <Count n={it.highs} word="high" className="bg-trend-high" />
                </span>
                <span className="whitespace-nowrap tabular-nums empty:hidden lg:empty:block">{change}</span>
                <span className="whitespace-nowrap tabular-nums empty:hidden lg:empty:block">
                  {it.costUsd !== null && it.costUsd > 0 ? `${formatUsdMonthly(it.costUsd)} savings` : null}
                </span>
                <span className="w-full lg:w-auto">{it.verdict}</span>
              </Link>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
