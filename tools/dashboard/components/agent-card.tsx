// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { cn } from "@/lib/utils";
import { formatRelativeTo, formatUsdMonthly, formatDateTime } from "@/lib/format";
import { SeverityBar } from "@/components/severity-bar";
import { AgentIcon } from "@/components/agent-icon";
import { splitHeadline } from "@/lib/pillars";
import type { AgentView } from "@/lib/pillars";
import { AgentTechnicalStrip } from "@/components/agent-technical-strip";
import { ClearBadge } from "@/components/clear-badge";
import { currencyGap, currencyNote } from "@/lib/fleet/currency";
import { hasUnverifiedCheck, UNVERIFIED_NOTE } from "@/lib/check-coverage";

/** Compact Overview card: identity row, severity bar, one clamped context line.
 *  The whole card links to the agent page; deep detail lives there. */
export function AgentCard({
  view,
  nowMs,
  cadence,
}: {
  view: AgentView;
  nowMs: number;
  cadence?: string;
}) {
  const run = view.lastRun;
  const headline = run ? splitHeadline(run.summary.headline) : null;
  const failed = view.status === "failed";
  // Status, not counts: a failed run can report zero criticals and highs and must not read as
  // healthy, and view.status is already "none" (never "healthy") when regionRuns is empty, so
  // this one check covers both a failed run and an agent that has never run.
  //
  // Currency is the second half (#788): a clean run past twice its schedule, a paused schedule or
  // an agent no longer deployed is not evidence about the account today, and Fleet's own health
  // row says so for the same agent (lib/fleet/currency.ts holds the one rule for both). The
  // status is untouched; only the treatment is withheld, and the note below says why.
  const gap = currencyGap(
    { lambda: view.lambda, schedules: view.schedules, lastRunAt: view.aggregate.lastRunAt },
    nowMs,
  );
  //
  // Verification is the third (#903): a check that crashed or was refused an AWS read has verified
  // nothing. Currency's note wins when both apply, the same precedence as the pillar cards.
  const unverified = hasUnverifiedCheck(view.regionRuns);
  const healthy = view.status === "healthy" && gap === null && !unverified;
  const gapNote = failed
    ? null
    : gap
      ? currencyNote(gap, view.aggregate.lastRunAt, new Date(nowMs))
      : unverified
        ? UNVERIFIED_NOTE
        : null;

  return (
    <Link
      href={`/agents/${view.agentId}`}
      className={cn(
        "block rounded-2xl border bg-surface p-3 shadow-xs transition-all hover:-translate-y-px hover:shadow-md",
        // Order is load-bearing: twMerge/cn resolves the LAST matching Tailwind class, so the
        // healthy clause must come after failed/border-line or a reorder could silently let a
        // green "healthy" border win over the red "failed" one on the same card.
        failed ? "border-status-risk/50" : "border-line",
        !run && "opacity-70",
        healthy && "border-status-healthy/40 bg-status-healthy/5",
      )}
    >
      <div className="flex items-center gap-2.5">
        <AgentIcon agentId={view.agentId} />
        <span className="min-w-0 truncate text-sm font-semibold tracking-tight text-fg">
          {view.displayName}
        </span>
        {healthy ? (
          <ClearBadge className="ml-auto" />
        ) : (
          <span className="ml-auto shrink-0 text-sm font-bold text-fg">
            {view.leadStat.value}{" "}
            <span className="text-xs font-medium text-fg-faint">{view.leadStat.label}</span>
          </span>
        )}
      </div>

      {view.regionRuns.length > 0 ? (
        <SeverityBar counts={view.aggregate.severityCounts} variant="bar" clear={healthy} className="mt-2.5" />
      ) : null}

      <p className="mt-2 truncate text-xs leading-relaxed text-fg-muted">
        {failed ? (
          <span className="font-medium text-status-risk">
            Scan failed{run?.run_error ? `: ${run.run_error}` : ""}
          </span>
        ) : view.regionRuns.length === 0 ? (
          "No runs yet"
        ) : view.regionRuns.length > 1 ? (
          <>
            {`${view.aggregate.regions.length} regions`}
            {view.pillarId === "cost" && view.aggregate.identifiedUsd !== null
              ? ` · ${formatUsdMonthly(view.aggregate.identifiedUsd)} identified`
              : ` · ${view.aggregate.findingsCount} findings`}
            {view.aggregate.lastRunAt ? (
              <span className="text-fg-faint">
                {" "}
                · {formatRelativeTo(view.aggregate.lastRunAt, new Date(nowMs))}
              </span>
            ) : null}
          </>
        ) : (
          <>
            {headline!.lead}
            {headline!.detail ? (
              <span className="technical-only"> — {headline!.detail}</span>
            ) : null}
            <span className="text-fg-faint"> · {formatRelativeTo(run!.run_started_at, new Date(nowMs))}</span>
          </>
        )}
      </p>

      {gapNote ? <p className="mt-1 text-xs font-medium text-status-attention">{gapNote}</p> : null}

      {/* Verbatim: `cadenceByAgent` (lib/fleet-page.ts) already dropped the summaries that are not
          a cadence, and the Schedules section on the same page prints this same field as produced,
          so lowercasing it here made the card disagree with the table and mangled the two shapes
          that carry case ("weekly (Mon)" and a raw cron expression). */}
      {cadence ? <p className="mt-1 text-xs text-fg-faint">Runs {cadence}</p> : null}

      <div className="technical-only mt-3 border-t border-dashed border-line pt-3 text-[0.6875rem] leading-relaxed text-fg-muted">
        {view.regionRuns.length > 0 ? (
          <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
            {/* Info is counted here too: the marks tail line above reads "N medium and below",
                which includes info, so a strip stopping at "low" contradicted it on an
                info-only agent. */}
            <span>
              {view.aggregate.severityCounts.critical} crit · {view.aggregate.severityCounts.high} high ·{" "}
              {view.aggregate.severityCounts.medium} med · {view.aggregate.severityCounts.low} low ·{" "}
              {view.aggregate.severityCounts.info} info
            </span>
            <span className="text-fg-faint">·</span>
            <span>{view.aggregate.regions.join(", ")}</span>
            {view.pillarId === "cost" && view.aggregate.identifiedUsd !== null ? (
              <>
                <span className="text-fg-faint">·</span>
                <span>{formatUsdMonthly(view.aggregate.identifiedUsd)} identified</span>
              </>
            ) : null}
            {view.aggregate.lastRunAt ? (
              <>
                <span className="text-fg-faint">·</span>
                <span>{formatDateTime(view.aggregate.lastRunAt)}</span>
              </>
            ) : null}
          </div>
        ) : (
          <span className="text-fg-faint">No runs yet</span>
        )}
      </div>
      <AgentTechnicalStrip view={view} />
    </Link>
  );
}
