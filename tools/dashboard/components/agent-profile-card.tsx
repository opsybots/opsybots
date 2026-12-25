// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { Card, CardBody } from "@/components/ui/card";
import { AgentIcon } from "@/components/agent-icon";
import { StatusPill } from "@/components/status-indicator";
import { SeverityBar } from "@/components/severity-bar";
import { AgentTechnicalStrip } from "@/components/agent-technical-strip";
import { AgentAboutDialog } from "@/components/agent-about-dialog";
import { RunNowButton } from "@/components/run-now-button";
import { hasUnverifiedCheck, UNVERIFIED_NOTE } from "@/lib/check-coverage";
import { cadenceLabel } from "@/lib/agent-landing";
import { formatRelative } from "@/lib/format";
import { cn } from "@/lib/utils";
import type { AgentView } from "@/lib/pillars";

const PTAG: Record<string, string> = {
  security: "bg-indigo-50 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300",
  cost: "bg-cyan-50 text-cyan-700 dark:bg-cyan-950 dark:text-cyan-300",
};

function Tile({ children }: { children: React.ReactNode }) {
  return <div className="rounded-lg border border-line bg-surface-2/40 px-3 py-2">{children}</div>;
}

export function AgentProfileCard({
  view,
  canRunNow,
  accountId,
  canSuppress,
}: {
  view: AgentView;
  canRunNow: boolean;
  accountId: string | null;
  /** The suppressions editor is all write UI, so it is hidden from a viewer. */
  canSuppress: boolean;
}) {
  const run = view.lastRun;
  const pillarTag = view.pillarId ? PTAG[view.pillarId] : null;

  return (
    <Card>
      <CardBody className="space-y-3">
        {/* identity + actions */}
        <div className="flex flex-wrap items-center gap-2.5">
          <AgentIcon agentId={view.agentId} className="h-9 w-9" />
          <span className="text-base font-semibold tracking-tight text-fg">{view.displayName}</span>
          {pillarTag && view.pillarId ? (
            <span
              className={cn(
                "rounded-full px-1.5 py-0.5 text-[0.5625rem] font-semibold uppercase tracking-wide",
                pillarTag,
              )}
            >
              {view.pillarId}
            </span>
          ) : null}
          <StatusPill status={view.status} />
          {view.status !== "failed" && hasUnverifiedCheck(view.regionRuns) ? (
            <span className="text-xs font-medium text-status-attention">{UNVERIFIED_NOTE}</span>
          ) : null}
          <div className="ml-auto flex flex-wrap items-center gap-2">
            {canRunNow && accountId ? (
              <RunNowButton accountId={accountId} agentId={view.agentId} />
            ) : null}
            <Link
              href={`/agents/${view.agentId}/runs`}
              className="rounded-lg border border-line bg-surface px-3 py-2 text-xs font-semibold text-fg"
            >
              Run history
            </Link>
            {canSuppress ? (
              <Link
                href={`/agents/${view.agentId}/suppressions`}
                className="rounded-lg border border-line bg-surface px-3 py-2 text-xs font-semibold text-fg"
              >
                Suppressions
              </Link>
            ) : null}
            <AgentAboutDialog agentId={view.agentId} displayName={view.displayName} />
          </div>
        </div>

        {/* stat tiles */}
        {run ? (
          <div className="grid gap-2 sm:grid-cols-3">
            <Tile>
              <div className="text-lg font-bold tracking-tight text-fg">{view.leadStat.value}</div>
              <div className="text-xs text-fg-muted">{view.leadStat.label}</div>
            </Tile>
            <Tile>
              <SeverityBar counts={view.aggregate.severityCounts} />
            </Tile>
            <Tile>
              <div className="text-xs text-fg-faint">Cadence</div>
              <div className="text-sm font-semibold text-fg">{cadenceLabel(view.schedules)}</div>
              <div className="text-xs text-fg-muted">ran {formatRelative(run.run_started_at)}</div>
            </Tile>
          </div>
        ) : (
          <p className="text-sm text-fg-muted">No runs yet for this agent.</p>
        )}

        <AgentTechnicalStrip view={view} />
      </CardBody>
    </Card>
  );
}
