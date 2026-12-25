// SPDX-License-Identifier: Apache-2.0
import { cn } from "@/lib/utils";
import { groupBySeverity } from "@/lib/findings";
import { SlimFindingRow } from "@/components/findings/slim-finding-row";
import type { SlimFinding } from "@/lib/findings-slice";
import type { Severity } from "@/lib/schema/findings";

const SEV_DOT: Record<Severity, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
  info: "bg-sev-info",
};

const SEV_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export function FindingsList({
  findings,
  agentId,
  singleRun,
}: {
  findings: SlimFinding[];
  agentId?: string;
  /** The page of one past run, which says nothing about a next run. */
  singleRun?: boolean;
}) {
  if (findings.length === 0) {
    return <p className="text-sm text-fg-muted">No findings on this run.</p>;
  }
  const groups = groupBySeverity(findings);
  return (
    <div className="space-y-4">
      {groups.map((g) => (
        <details key={g.severity} open className="group">
          <summary className="flex cursor-pointer list-none items-center gap-2 px-0.5 py-1 text-xs font-bold uppercase tracking-wide text-fg [&::-webkit-details-marker]:hidden">
            <span aria-hidden="true" className="select-none text-fg-faint transition-transform group-open:rotate-90">›</span>
            <span className={cn("h-2.5 w-2.5 rounded-full", SEV_DOT[g.severity])} />
            {SEV_LABEL[g.severity]}
            <span className="rounded-full bg-surface-2 px-2 py-0.5 text-[0.625rem] font-semibold text-fg-muted">
              {g.count}
            </span>
          </summary>
          <div className="mt-2 space-y-2">
            {g.findings.map((f) => (
              // The run is in the key so another account's or a newer run's finding with the same
              // ID gets a new row, not the detail this one already fetched.
              <SlimFindingRow
                key={`${f.runId}:${f.finding_id}`}
                f={f}
                agentId={agentId}
                singleRun={singleRun}
              />
            ))}
          </div>
        </details>
      ))}
    </div>
  );
}
