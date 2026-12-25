// SPDX-License-Identifier: Apache-2.0
import { cn } from "@/lib/utils";
import { cronToFriendly, formatDuration, formatTokens } from "@/lib/format";
import type { AgentView } from "@/lib/pillars";
import { TechnicalStripRow } from "@/components/technical-strip-row";

export function AgentTechnicalStrip({ view }: { view: AgentView }) {
  const { lambda, schedules, lastRun } = view;
  const schedule =
    schedules.length > 0
      ? // Deduped: a multi-region agent has one rule per region, almost always on the same cron,
        // and repeating the identical label once per region says nothing. Genuinely differing
        // schedules still all show.
        [...new Set(schedules.map((s) => cronToFriendly(s.schedule_expression ?? "")))].join(" · ")
      : "—";
  return (
    <div className="technical-only mt-3 grid gap-1.5 border-t border-dashed border-line pt-3">
      <TechnicalStripRow k="lambda">
        <span
          className={cn(
            "mr-1.5 rounded-sm px-1.5 py-0.5 text-[0.5625rem] font-semibold ring-1 ring-inset",
            lambda.exists
              ? "bg-status-healthy/10 text-status-healthy ring-status-healthy/25"
              : "bg-status-risk/10 text-status-risk ring-status-risk/25",
          )}
        >
          {lambda.exists ? lambda.state ?? "Active" : "missing"}
        </span>
        {lambda.function_name}
        {lambda.image_tag ? ` · tag ${lambda.image_tag}` : ""}
      </TechnicalStripRow>
      <TechnicalStripRow k="schedule">{schedule}</TechnicalStripRow>
      {lastRun ? (
        <TechnicalStripRow k="last run">
          {formatDuration(lastRun.metrics.duration_seconds)} ·{" "}
          {formatTokens(lastRun.metrics.tokens_input)}→{formatTokens(lastRun.metrics.tokens_output)} tok ·{" "}
          ${lastRun.metrics.model_cost_usd.toFixed(3)} ·{" "}
          {lastRun.run_id.slice(0, 8)}…
        </TechnicalStripRow>
      ) : null}
    </div>
  );
}
