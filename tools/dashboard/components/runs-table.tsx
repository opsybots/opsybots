// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { Badge } from "@/components/ui/badge";
import { SeverityBar } from "@/components/severity-bar";
import { formatDateTime, formatRelative, formatDuration } from "@/lib/format";
import { splitHeadline } from "@/lib/pillars";
import type { AgentRun } from "@/lib/schema/findings";

export function RunsTable({ agent_id, runs }: { agent_id: string; runs: AgentRun[] }) {
  return (
    <div className="overflow-x-auto rounded-xl border border-line bg-surface shadow-xs">
      <table className="min-w-full divide-y divide-line">
        <thead className="bg-surface-2 text-left text-[0.6875rem] uppercase tracking-wide text-fg-faint">
          <tr>
            <th scope="col" className="px-4 py-2 font-medium">Started</th>
            <th scope="col" className="px-4 py-2 font-medium">Region</th>
            <th scope="col" className="px-4 py-2 font-medium">Status</th>
            <th scope="col" className="px-4 py-2 font-medium">Findings</th>
            <th scope="col" className="px-4 py-2 font-medium">Headline</th>
            <th scope="col" className="technical-only px-4 py-2 font-medium">Run detail</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line-subtle text-sm">
          {runs.length === 0 ? (
            <tr>
              <td colSpan={6} className="px-4 py-6 text-center text-sm text-fg-muted">
                No runs match the current filters.
              </td>
            </tr>
          ) : (
            runs.map((r) => {
              const headline = splitHeadline(r.summary.headline);
              return (
                <tr key={r.run_id} className="hover:bg-surface-2">
                  <td className="px-4 py-2 align-top">
                    <Link
                      href={`/agents/${agent_id}/runs/${r.run_id}`}
                      className="font-medium text-fg hover:text-accent-text hover:underline"
                    >
                      {formatDateTime(r.run_started_at)}
                    </Link>
                    <div className="text-xs text-fg-faint">{formatRelative(r.run_started_at)}</div>
                  </td>
                  <td className="px-4 py-2 align-top font-mono text-xs text-fg-muted">
                    {r.scope.aws_region}
                  </td>
                  <td className="px-4 py-2 align-top">
                    <Badge
                      tone={
                        r.run_status === "success"
                          ? "success"
                          : r.run_status === "partial"
                            ? "warning"
                            : "danger"
                      }
                    >
                      {r.run_status}
                    </Badge>
                  </td>
                  <td className="px-4 py-2 align-top">
                    <SeverityBar counts={r.summary.severity_counts} />
                  </td>
                  <td className="px-4 py-2 align-top text-fg-muted">
                    <div className="line-clamp-2 max-w-md">
                      {headline.lead}
                      {headline.detail ? (
                        <span className="technical-only"> — {headline.detail}</span>
                      ) : null}
                    </div>
                  </td>
                  <td className="technical-only px-4 py-2 align-top font-mono text-[0.6875rem] text-fg-muted">
                    <div>
                      {formatDuration(r.metrics.duration_seconds)} · $
                      {r.metrics.model_cost_usd.toFixed(3)}
                    </div>
                    <div className="text-fg-faint">{r.run_id.slice(0, 8)}…</div>
                  </td>
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
}
