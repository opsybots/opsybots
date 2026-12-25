// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { formatUsdMonthly } from "@/lib/format";
import { severityPhrase, type Brief } from "@/lib/brief";
import { buildBriefActions, type BriefAction } from "@/lib/brief-actions";
import type { OverviewBrief } from "@/lib/brief-ensure";

/** Sun glyph, stroke style matching the sidebar icon set. */
export function SunIcon() {
  return (
    <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4m11.4-11.4 1.4-1.4" />
    </svg>
  );
}

function Chips({ input }: { input: OverviewBrief["input"] }) {
  const s = input.stats;
  return (
    <div className="mb-3 flex flex-wrap gap-1.5">
      {/* Only when it is NOT the full fleet. Coverage on the Best Practices card looks like it
          already says this and does not: its "N agents" is views.length, every agent discovered,
          which is this chip's DENOMINATOR. Nothing else on the Overview carries the numerator, so
          at 7 of 9 the card would show "9 agents" and no hint that two never reported. Hiding it
          at parity drops the chip from the healthy case, where it was noise, and keeps it for the
          case it exists to flag. */}
      {s.ranCount < s.totalAgents && (
        <span className="rounded-full border border-status-attention/30 bg-status-attention/10 px-2 py-0.5 text-[0.6875rem] font-semibold text-status-attention">
          {s.ranCount} / {s.totalAgents} agents ran
        </span>
      )}
      {s.criticals > 0 && (
        <span className="rounded-full border border-status-risk/35 bg-status-risk/10 px-2 py-0.5 text-[0.6875rem] font-semibold text-status-risk">
          {s.criticals} critical
        </span>
      )}
      {s.highs > 0 && (
        <span className="rounded-full border border-status-attention/30 bg-status-attention/10 px-2 py-0.5 text-[0.6875rem] font-semibold text-status-attention">
          {s.highs} high
        </span>
      )}
      {s.costUsd !== null && (
        <span className="rounded-full border border-accent/30 bg-accent/10 px-2 py-0.5 text-[0.6875rem] font-semibold text-accent-text">
          {formatUsdMonthly(s.costUsd)} savings
        </span>
      )}
    </div>
  );
}

/**
 * The weekly report's ranked actions, COPIED here rather than moved: the report stays
 * self-contained for printing and email (spec 1.3).
 *
 * Unlike the report's copy, these are links. Every finding id in the group reaches the href, since
 * a priority routinely spans agents and PriorityRow.agentId is only the first candidate's. No
 * severity or agent chip: the card's job is what to do next, not how bad it is, and neither field
 * is available on the header-tier shape this path carries.
 */
function Actions({ actions }: { actions: BriefAction[] }) {
  if (actions.length === 0) return null;
  return (
    <div className="mt-4 border-t border-accent/15 pt-3">
      <p className="mb-2 text-[0.625rem] font-bold uppercase tracking-wider text-fg-faint">
        This week&apos;s priorities
      </p>
      <ol className="space-y-1">
      {actions.map((a) => (
        <li key={a.rank}>
          <Link
            href={a.href}
            className="group flex gap-2.5 rounded-lg px-2 py-1.5 transition-colors hover:bg-accent/10"
          >
            <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-accent/15 text-[0.6875rem] font-extrabold text-accent-text">
              {a.rank}
            </span>
            <span className="min-w-0">
              <span className="block line-clamp-2 text-xs font-semibold text-fg group-hover:underline">
                {a.title}
              </span>
              <span className="block line-clamp-2 text-[0.6875rem] leading-snug text-fg-faint">
                {a.rationale}
              </span>
            </span>
          </Link>
        </li>
      ))}
      </ol>
    </div>
  );
}

export function WeeklyBrief({ overview, fallback }: { overview: OverviewBrief; fallback: Brief }) {
  const { executive, technical } = overview;
  return (
    <section className="relative flex h-full flex-col overflow-hidden rounded-2xl border border-accent/25 bg-linear-to-br from-accent/15 via-accent/5 to-transparent p-5 shadow-xs">
      <div className="flex items-center gap-2">
        <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-accent/15 text-accent-text">
          <SunIcon />
        </span>
        <h2 className="text-sm font-bold tracking-tight text-fg">Weekly Brief</h2>
        <span className="ml-auto text-xs font-medium text-fg-faint">{overview.input.dateLine}</span>
      </div>

      <div className="flex flex-1 flex-col">
        <div className="py-3.5">
          <Chips input={overview.input} />
          {/* Technical mode only now: Executive mode has its own Overview
              (components/executive-overview.tsx), which leads with the verdict. Both halves of the
              prose come from one snapshot, so the pair is the test for "this week has prose". */}
          {executive && technical ? (
            // First technical paragraph. Full narrative on the report.
            <div className="text-sm leading-relaxed text-fg-muted">{technical.paragraphs[0]}</div>
          ) : (
            <MechanicalBrief brief={fallback} />
          )}
          <Actions actions={buildBriefActions(overview.priorities)} />
        </div>
        <div className="mt-auto flex items-center justify-between pt-2">
          {/* Primary action, so it takes the solid accent fill from the `accent`
              variant in components/ui/button.tsx. Findings stays outlined beside it. */}
          <Link
            href={`/reports/${overview.input.weekStart}`}
            className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-accent-fg transition-colors hover:bg-accent/90"
          >
            Weekly Report
            <span aria-hidden>→</span>
          </Link>
          <Link
            href="/findings?focus=actionable"
            className="inline-flex items-center gap-1.5 rounded-lg border border-accent/40 px-3 py-1.5 text-xs font-semibold text-accent-text transition-colors hover:bg-accent/10"
          >
            Findings
            <span aria-hidden>→</span>
          </Link>
        </div>
      </div>
    </section>
  );
}

function MechanicalBrief({ brief }: { brief: Brief }) {
  const sev = severityPhrase(brief.criticals, brief.highs);
  if (brief.isEmpty) {
    return <p className="text-sm leading-relaxed text-fg-muted">No scans this week.</p>;
  }
  return (
    <p className="text-sm leading-relaxed text-fg-muted">
      This week, {brief.ranCount} of {brief.totalAgents} agents ran
      {sev ? <>, surfacing {sev}</> : <>, with nothing new to flag</>}.
      {brief.callout ? <> {brief.callout.agentName}: {brief.callout.text}</> : null}
    </p>
  );
}
