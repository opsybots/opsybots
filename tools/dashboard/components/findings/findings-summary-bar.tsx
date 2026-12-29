// SPDX-License-Identifier: Apache-2.0
import { cn } from "@/lib/utils";
import { formatDateTime } from "@/lib/format";
import type { FindingsSummary } from "@/lib/all-findings";
import type { Severity } from "@/lib/schema/findings";

const CHIPS: { sev: Severity; label: string; dot: string }[] = [
  { sev: "critical", label: "critical", dot: "bg-sev-critical" },
  { sev: "high", label: "high", dot: "bg-sev-high" },
  { sev: "medium", label: "medium", dot: "bg-sev-medium" },
  { sev: "low", label: "low", dot: "bg-sev-low" },
  { sev: "info", label: "info", dot: "bg-sev-info" },
];

export function FindingsSummaryBar({
  summary,
  asOf,
  hideAgentCount = false,
}: {
  summary: FindingsSummary;
  asOf: string | null;
  hideAgentCount?: boolean;
}) {
  // Informational ones have their own chip, so the heading counts what there is to act on.
  const open = summary.total - summary.informational;
  return (
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-2">
      <span className="text-lg font-bold tracking-tight text-fg">
        {open} {open === 1 ? "finding" : "findings"}
      </span>
      <div className="flex flex-wrap items-center gap-2">
        {CHIPS.filter((c) => summary.severityCounts[c.sev] > 0).map((c) => (
          <span
            key={c.sev}
            className="inline-flex items-center gap-1.5 rounded-full bg-surface-2 px-2 py-0.5 text-xs font-medium text-fg-muted"
          >
            <span className={cn("h-2 w-2 rounded-full", c.dot)} />
            {summary.severityCounts[c.sev]} {c.label}
          </span>
        ))}
      </div>
      <span className="text-xs text-fg-faint">
        {hideAgentCount
          ? null
          : `· ${summary.agentCount} ${summary.agentCount === 1 ? "agent" : "agents"} `}
        · {summary.regionCount} {summary.regionCount === 1 ? "region" : "regions"} · as of{" "}
        {formatDateTime(asOf)}
      </span>
    </div>
  );
}
