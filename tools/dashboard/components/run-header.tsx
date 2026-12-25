// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { Badge } from "@/components/ui/badge";
import { Card, CardBody, CardHeader, CardTitle } from "@/components/ui/card";
import { SeverityBar } from "@/components/severity-bar";
import {
  formatDateTime,
  formatRelative,
  formatNumber,
  formatDuration,
} from "@/lib/format";
import type { AgentRun } from "@/lib/schema/findings";

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="text-[0.6875rem] uppercase tracking-wide text-fg-faint">{label}</div>
      <div className="text-sm text-fg">{value}</div>
    </div>
  );
}

export function RunHeader({
  agentId,
  run,
  displayName,
  canSuppress,
}: {
  agentId: string;
  run: AgentRun;
  displayName: string;
  /** The suppressions editor is all write UI, so it is hidden from a viewer. */
  canSuppress: boolean;
}) {
  const tone =
    run.run_status === "success" ? "success" : run.run_status === "partial" ? "warning" : "danger";
  // No-LLM agents (e.g. drift-watcher) zero their RunMetrics — showing "0 tokens · $0.000"
  // would imply a Bedrock step that never ran, so hide those cells when the run used no LLM.
  const usedLlm =
    run.metrics.tokens_input > 0 ||
    run.metrics.tokens_output > 0 ||
    run.metrics.model_cost_usd > 0;
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2.5">
          <CardTitle>{displayName}</CardTitle>
          <Badge tone="muted">v{run.agent_version}</Badge>
          <Badge tone={tone}>{run.run_status}</Badge>
          <Badge tone="info" className="font-mono">{run.scope.aws_region}</Badge>
          <Badge tone="muted">{run.scope.environment}</Badge>
        </div>
        {canSuppress ? (
          <Link
            href={`/agents/${agentId}/suppressions`}
            className="text-xs font-semibold text-accent-text"
          >
            Manage suppressions →
          </Link>
        ) : null}
      </CardHeader>
      <CardBody>
        <div className="text-xs text-fg-muted" title={formatDateTime(run.run_started_at)}>
          {formatDateTime(run.run_started_at)} · {formatRelative(run.run_started_at)}
        </div>
        <p className="mt-2 text-sm text-fg">{run.summary.headline}</p>
        {run.run_error ? (
          <p className="mt-2 rounded-sm border border-red-200 bg-red-50 p-2 text-xs text-red-800 dark:border-red-900 dark:bg-red-950 dark:text-red-300">
            run_error: {run.run_error}
          </p>
        ) : null}
        {run.contract_violations && Object.keys(run.contract_violations).length > 0 ? (
          <p className="mt-2 rounded-sm border border-line bg-surface p-2 text-xs text-fg-muted">
            output contract:{" "}
            {Object.entries(run.contract_violations)
              .map(([rule, count]) => `${rule} ${count}`)
              .join(" · ")}
          </p>
        ) : null}
        <div className="mt-3">
          <SeverityBar counts={run.summary.severity_counts} />
        </div>
        <div className="technical-only mt-4 grid grid-cols-2 gap-4 text-xs md:grid-cols-4">
          <Metric label="duration" value={formatDuration(run.metrics.duration_seconds)} />
          {usedLlm ? (
            <>
              <Metric
                label="tokens"
                value={`${formatNumber(run.metrics.tokens_input)} in · ${formatNumber(run.metrics.tokens_output)} out`}
              />
              <Metric label="bedrock cost" value={`$${run.metrics.model_cost_usd.toFixed(3)}`} />
            </>
          ) : null}
          <Metric label="run id" value={run.run_id} />
        </div>
      </CardBody>
    </Card>
  );
}
