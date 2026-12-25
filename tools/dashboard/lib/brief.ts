// SPDX-License-Identifier: Apache-2.0
// Mechanical Weekly Brief digest for the Overview. Pure: no I/O, no LLM.
// All counts and dollars are computed here (repo rule: models never emit numbers).
import type { AgentView } from "@/lib/pillars";
import { splitHeadline } from "@/lib/pillars";
import { formatRelativeTo, formatUsdMonthly } from "@/lib/format";
import { weekStartOf, weekLabelOf } from "@/lib/week";

const WINDOW_MS = 7 * 24 * 60 * 60 * 1000;

export interface BriefCallout {
  agentName: string;
  /** Headline narrative detail when present, else the mechanical lead. */
  text: string;
}

export interface Brief {
  /** e.g. "Week of July 6" (Monday-anchored UTC week label of `now`, deterministic). */
  dateLine: string;
  ranCount: number;
  totalAgents: number;
  criticals: number;
  highs: number;
  callout: BriefCallout | null;
  /** Total $/mo identified by cost-pillar agents that ran in the window. */
  costUsd: number | null;
  failedAgents: string[];
  /** Most recent run across all agents, for the empty state. */
  lastActivity: { agentName: string; relative: string } | null;
  isEmpty: boolean;
}

/** "1 new critical and 2 new highs" | "2 new criticals" | null when both zero. */
export function severityPhrase(criticals: number, highs: number): string | null {
  const parts: string[] = [];
  if (criticals > 0) parts.push(`${criticals} new critical${criticals === 1 ? "" : "s"}`);
  if (highs > 0) parts.push(`${highs} new high${highs === 1 ? "" : "s"}`);
  return parts.length > 0 ? parts.join(" and ") : null;
}

function startedWithin(view: AgentView, now: Date): boolean {
  const t = view.aggregate.lastRunAt ? new Date(view.aggregate.lastRunAt).getTime() : NaN;
  if (Number.isNaN(t)) return false;
  // Future-skewed timestamps count as recent (clock drift tolerance).
  return now.getTime() - t < WINDOW_MS;
}

function critOf(v: AgentView): number {
  return v.aggregate.severityCounts.critical;
}
function highOf(v: AgentView): number {
  return v.aggregate.severityCounts.high;
}

function pickWorst(ran: AgentView[]): AgentView | null {
  let best: AgentView | null = null;
  for (const v of ran) {
    if (critOf(v) === 0 && highOf(v) === 0) continue;
    if (!best) {
      best = v;
      continue;
    }
    if (critOf(v) > critOf(best) || (critOf(v) === critOf(best) && highOf(v) > highOf(best))) {
      best = v;
    }
  }
  return best;
}

/** Compose the Weekly Brief from the latest runs already fetched for the page. */
export function buildBrief(views: AgentView[], now: Date): Brief {
  const dateLine = weekLabelOf(weekStartOf(now));

  const ran = views.filter((v) => startedWithin(v, now));
  const criticals = ran.reduce((s, v) => s + critOf(v), 0);
  const highs = ran.reduce((s, v) => s + highOf(v), 0);

  let callout: BriefCallout | null = null;
  const worst = pickWorst(ran);
  if (worst) {
    let text: string;
    if (worst.regionRuns.length > 1) {
      text =
        worst.pillarId === "cost" && worst.aggregate.identifiedUsd !== null
          ? `${worst.aggregate.regions.length} regions · ${formatUsdMonthly(worst.aggregate.identifiedUsd)} identified`
          : `${worst.aggregate.regions.length} regions · ${worst.aggregate.findingsCount} findings`;
    } else {
      const { lead, detail } = splitHeadline(worst.lastRun!.summary.headline);
      text = detail || lead;
    }
    callout = { agentName: worst.displayName, text };
  }

  let costUsd: number | null = null;
  for (const v of ran) {
    if (v.pillarId !== "cost") continue;
    if (v.aggregate.identifiedUsd !== null) costUsd = (costUsd ?? 0) + v.aggregate.identifiedUsd;
  }

  const failedAgents = ran.filter((v) => v.status === "failed").map((v) => v.displayName);

  let lastActivity: Brief["lastActivity"] = null;
  let latest = -Infinity;
  for (const v of views) {
    if (!v.aggregate.lastRunAt) continue;
    const t = new Date(v.aggregate.lastRunAt).getTime();
    if (!Number.isNaN(t) && t > latest) {
      latest = t;
      lastActivity = { agentName: v.displayName, relative: formatRelativeTo(v.aggregate.lastRunAt, now) };
    }
  }

  return {
    dateLine,
    ranCount: ran.length,
    totalAgents: views.length,
    criticals,
    highs,
    callout,
    costUsd,
    failedAgents,
    lastActivity,
    isEmpty: ran.length === 0,
  };
}
