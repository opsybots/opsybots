// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { formatUsdMonthly } from "@/lib/format";
import type { ReportListItem } from "@/lib/report-history";
import type { AgentStatus } from "@/lib/pillars";
import { weekLabelOf } from "@/lib/week";

function dotClass(status: AgentStatus): string {
  return status === "risk" ? "bg-status-risk" : status === "attention" ? "bg-status-attention" : status === "failed" ? "bg-status-risk" : "bg-status-healthy";
}

function weekLabel(date: string): string {
  return weekLabelOf(date); // "Week of Jun 15"-style; date is the week-Monday anchor
}

function monthLabel(date: string): string {
  return new Date(`${date}T00:00:00Z`).toLocaleDateString("en-US", { month: "long", year: "numeric", timeZone: "UTC" });
}

function Badge({ tone, children }: { tone: "risk" | "attention" | "accent"; children: React.ReactNode }) {
  const cls = {
    risk: "border-status-risk/35 bg-status-risk/10 text-status-risk",
    attention: "border-status-attention/30 bg-status-attention/10 text-status-attention",
    accent: "border-accent/30 bg-accent/10 text-accent",
  }[tone];
  return <span className={`rounded-full border px-2 py-0.5 text-[0.6875rem] font-semibold ${cls}`}>{children}</span>;
}

export function ReportList({ items }: { items: ReportListItem[] }) {
  if (items.length === 0) {
    return (
      <div className="rounded-2xl border border-line bg-surface p-8 text-center text-sm text-fg-muted">
        <p className="font-medium text-fg">No reports yet</p>
        <p className="mt-1">Your first report is generated after the next weekly scan.</p>
      </div>
    );
  }

  let lastMonth = "";
  return (
    <div className="flex flex-col gap-2">
      {items.flatMap((it) => {
        const month = it.snapshotDate.slice(0, 7);
        const showHeader = month !== lastMonth;
        lastMonth = month;
        const row = (
          <Link
            key={it.snapshotDate}
            href={`/reports/${it.snapshotDate}`}
            className="flex items-center gap-3 rounded-xl border border-line bg-surface p-4 transition-colors hover:border-accent/40"
          >
            <span className={`h-2 w-2 shrink-0 rounded-full ${dotClass(it.status)}`} />
            <span className="w-40 shrink-0 whitespace-nowrap text-sm font-semibold text-fg">{weekLabel(it.snapshotDate)}</span>
            <span className="flex flex-wrap gap-1.5">
              {it.criticals > 0 && <Badge tone="risk">{it.criticals} critical</Badge>}
              {it.highs > 0 && <Badge tone="attention">{it.highs} high</Badge>}
              {it.costUsd !== null && it.costUsd > 0 && <Badge tone="accent">{formatUsdMonthly(it.costUsd)} savings</Badge>}
            </span>
            {it.verdict && (
              <span className="ml-auto hidden truncate text-xs text-fg-muted md:block md:max-w-[42%]">{it.verdict}</span>
            )}
          </Link>
        );
        if (!showHeader) return [row];
        return [
          <p
            key={`h-${month}`}
            className="mb-1 mt-3 px-1 text-[0.65625rem] font-bold uppercase tracking-wider text-fg-faint first:mt-0"
          >
            {monthLabel(it.snapshotDate)}
          </p>,
          row,
        ];
      })}
    </div>
  );
}
