// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import type { FindingsTrend, TrendWeek } from "@/lib/findings-trend";
import { cn } from "@/lib/utils";

/**
 * Open critical and high findings by week. Server-rendered HTML with no chart library: 26 columns
 * need no drawing code in the browser, and each column is a link to that week's report, so the
 * pointer, the keyboard and a screen reader all reach the same thing. The list under it is the
 * same numbers as text.
 *
 * The two fills are their own tokens, not sev-critical and sev-high: stacked, those two are too
 * close to tell apart (globals.css).
 */
export function FindingsTrendChart({ trend }: { trend: FindingsTrend }) {
  const top = trend.ticks[trend.ticks.length - 1]!;
  const n = trend.weeks.length;
  return (
    <section aria-labelledby="findings-trend" className="rounded-xl border border-line bg-surface p-5 shadow-xs">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
        <div>
          <h2 id="findings-trend" className="text-sm font-semibold text-fg">
            Critical and high findings by week
          </h2>
          <p className="mt-1 text-sm text-fg-muted">{trend.summary}</p>
        </div>
        <ul className="flex gap-4 text-xs text-fg-muted">
          <Key className="bg-trend-critical">Critical</Key>
          <Key className="bg-trend-high">High</Key>
        </ul>
      </div>

      <div className="mt-6 flex gap-3">
        <div aria-hidden className="relative h-40 w-5 shrink-0 text-right text-xs tabular-nums text-fg-faint">
          {trend.ticks.map((t) => (
            <span key={t} className="absolute right-0 translate-y-1/2 leading-none" style={{ bottom: `${(t / top) * 100}%` }}>
              {t}
            </span>
          ))}
        </div>
        <div className="min-w-0 flex-1">
          <div className="relative h-40">
            {trend.ticks.map((t) => (
              <div
                key={t}
                aria-hidden
                className={cn("absolute inset-x-0 border-t", t === 0 ? "border-line" : "border-line-subtle")}
                style={{ bottom: `${(t / top) * 100}%` }}
              />
            ))}
            <ol className="relative flex h-full">
              {trend.weeks.map((w, i) => (
                <Column key={w.week} week={w} top={top} edge={i < 3 ? "left" : i >= n - 3 ? "right" : null} />
              ))}
            </ol>
          </div>
          <div aria-hidden className="mt-2 flex h-4 text-xs text-fg-faint">
            {trend.weeks.map((w) => (
              <span key={w.week} className="max-w-12 flex-1 whitespace-nowrap">
                {w.month ? <span className="block w-0">{w.month}</span> : null}
              </span>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}

function Key({ className, children }: { className: string; children: React.ReactNode }) {
  return (
    <li className="flex items-center gap-1.5">
      <span aria-hidden className={cn("h-2.5 w-2.5 rounded-xs", className)} />
      {children}
    </li>
  );
}

function Column({ week, top, edge }: { week: TrendWeek; top: number; edge: "left" | "right" | null }) {
  const c = week.counts;
  if (!c) {
    return (
      <li className="max-w-12 flex-1">
        <span className="sr-only">Week of {week.day}: no report</span>
      </li>
    );
  }
  return (
    <li className="group relative max-w-12 flex-1">
      <Link
        href={`/reports/${week.week}`}
        aria-label={`Week of ${week.day}: ${c.criticals} critical, ${c.highs} high`}
        className="flex h-full flex-col items-center justify-end rounded-sm transition-colors hover:bg-surface-2 focus-visible:bg-surface-2 focus-visible:outline-2 focus-visible:outline-accent"
      >
        {/* A clean week still gets a mark, so it cannot be mistaken for a week with no report. */}
        {c.total === 0 ? <span aria-hidden className="h-0.5 w-3/5 max-w-6 bg-status-healthy" /> : null}
        {c.highs > 0 ? (
          <span
            aria-hidden
            className="w-3/5 max-w-6 rounded-t-sm bg-trend-high"
            style={{ height: `${(c.highs / top) * 100}%` }}
          />
        ) : null}
        {c.criticals > 0 ? (
          <span
            aria-hidden
            className={cn("w-3/5 max-w-6 bg-trend-critical", c.highs > 0 ? "border-t-2 border-surface" : "rounded-t-sm")}
            style={{ height: `${(c.criticals / top) * 100}%` }}
          />
        ) : null}
      </Link>
      <div
        aria-hidden
        className={cn(
          "pointer-events-none absolute z-10 mb-2 hidden whitespace-nowrap rounded-lg border border-line bg-surface px-3 py-2 text-xs text-fg-muted shadow-md group-hover:block group-focus-within:block",
          edge === "left" ? "left-0" : edge === "right" ? "right-0" : "left-1/2 -translate-x-1/2",
        )}
        style={{ bottom: `${(c.total / top) * 100}%` }}
      >
        <p className="font-medium text-fg">Week of {week.day}</p>
        <p className="mt-0.5 tabular-nums">
          <span className="font-semibold text-fg">{c.criticals}</span> critical ·{" "}
          <span className="font-semibold text-fg">{c.highs}</span> high
        </p>
      </div>
    </li>
  );
}
