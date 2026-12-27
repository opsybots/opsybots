// SPDX-License-Identifier: Apache-2.0
// Pure evidence packet for the Weekly Brief and report. No I/O, no LLM.
// Owns every count and dollar figure (repo rule: the model never emits numbers).
import { createHash } from "node:crypto";
import type { AgentView, AgentViewFull, PillarId, AgentStatus, Posture } from "@/lib/pillars";
import { rollupPillars, overallPosture, fleetRunCostUsd, PILLARS } from "@/lib/pillars";
import { rollupPractices, summarizePractices, type PracticeCounts } from "@/lib/practices";
import { DEFAULT_ORG_CONTEXT } from "@/lib/org-context";
import { hasUnverifiedCheck } from "@/lib/check-coverage";
import type { Severity } from "@/lib/schema/findings";
import { weekStartOf, weekLabelOf } from "@/lib/week";

const WINDOW_MS = 7 * 24 * 60 * 60 * 1000;
const REPORT_WINDOW_DAYS = 7;
const MAX_CANDIDATES = 25;
const PILLAR_DETAIL_PER = 6;

const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export interface Candidate {
  findingId: string;
  agentId: string;
  pillarId: PillarId | null;
  severity: Severity;
  title: string;
  recommendation: string;
  resources: string[];
  impactUsd: number | null;
  tags: string[];
}

export interface PillarLine {
  pillarId: PillarId;
  label: string;
  status: AgentStatus;
  crit: number;
  high: number;
  /** Medium and low findings together, from the run summaries. */
  lesser: number;
  /** False when an agent here has no run in the report's week, or a check could not look. `status`
   *  reads "healthy" either way, so this is what stops the report clearing a pillar nobody finished. */
  fullyChecked: boolean;
  agentNames: string[];
}

export interface BriefStats {
  criticals: number;
  highs: number;
  costUsd: number | null;
  ranCount: number;
  totalAgents: number;
  actionableTotal: number;
  /** Bedrock inference cost of the current scan cycle (sum of each agent's latest run cost). */
  runCostUsd: number;
}

/**
 * Everything the packet derives from run SUMMARIES: counts, dollars, posture, pillar status.
 * Every field here comes from view.aggregate, view.lambda or regionRuns[].run_id, so a caller
 * that needs only this can render from the header parse tier and never pay to parse findings[].
 * It deliberately does NOT declare candidates or pillarDetail: a BriefCore consumer cannot read
 * them at all, rather than reading an empty list that looks like "no findings".
 */
export interface BriefCore {
  generatedAt: string;
  dateLine: string;
  windowDays: number;
  dataVersion: string;
  weekStart: string;
  orgContext: string | null;
  posture: Posture;
  stats: BriefStats;
  pillars: PillarLine[];
  /**
   * Best-practice counts as of composition, from the baked `checks[]` block.
   *
   * BAKED, not the live suppression overlay the Overview card uses, and deliberately: every other
   * number on the report is baked at compose time so an archived week describes that week, and
   * /reports/[date] renders reports up to a year old.
   *
   * OPTIONAL on the read side, and adding it deliberately did NOT bump BRIEF_SCHEMA_VERSION, for
   * the reason `degradedAttempts` records in lib/brief-compose.ts: that rule exists so a cached
   * snapshot cannot serve stale CONTENT, and no content moved here. The field is additive and
   * absent reads as unknown, so a report cached before this shipped renders no coverage line
   * rather than claiming "0 of 0". Bumping would force one Bedrock regeneration per account-week
   * to make one line appear a few days earlier.
   */
  practices?: PracticeCounts;
}

/** The full evidence packet: the core plus the two findings-derived sections. Only the report
 *  generator (Bedrock prose, priority rows) needs these, and only it pays for the full tier. */
export interface BriefInput extends BriefCore {
  candidates: Candidate[];
  pillarDetail: { pillarId: PillarId; label: string; findings: Candidate[] }[];
}

function startedWithin(v: AgentView, now: Date): boolean {
  const t = v.aggregate.lastRunAt ? new Date(v.aggregate.lastRunAt).getTime() : NaN;
  if (Number.isNaN(t)) return false;
  return now.getTime() - t < WINDOW_MS;
}

// Bumped when the composed ReportModel shape OR its content contract changes, so same-week cached
// snapshots regenerate instead of being served stale. 3 to 4: the pillar-note contract (a brief
// cached before it has empty notes baked into pillars[].note). 4 to 5: the posture headline can say
// "some checks could not run" (#903), so a brief cached before it holds the old headline. 5 to 6:
// findings are ordered by the size of their amount, so a brief cached before it can have left the
// biggest savings out of its pillar detail and its priorities. 6 to 7: priorities are ordered by
// severity, and the prose must not mention compliance nobody named or describe a pillar with no
// finding, so a brief cached before it can get all three wrong.
export const BRIEF_SCHEMA_VERSION = "7";

export function dataVersionOf(views: AgentView[], schemaVersion: string = BRIEF_SCHEMA_VERSION): string {
  const pairs = views
    .map((v) => `${v.agentId}:${v.regionRuns.map((r) => r.run_id).sort().join(",") || "none"}`)
    .sort()
    .join("|");
  return createHash("sha256").update(`${schemaVersion}:${pairs}`).digest("hex").slice(0, 16);
}

/** What the reader said about their organization, or null. The stock text counts as null: it is on
 *  every install where nobody typed one, and passing it on let the model add a compliance sentence. */
export function orgContextOf(views: AgentView[]): string | null {
  for (const v of views) {
    const oc = v.lambda.org_context?.trim();
    if (oc && oc !== DEFAULT_ORG_CONTEXT) return oc;
  }
  return null;
}

/** The pillars the model is shown at least one finding for: the only ones it can say anything about. */
export function pillarsWithCandidates(input: Pick<BriefInput, "pillars" | "candidates">): PillarId[] {
  const shown = new Set(input.candidates.map((c) => c.pillarId));
  return input.pillars.map((p) => p.pillarId).filter((id) => shown.has(id));
}

function candidatesFrom(views: AgentViewFull[]): Candidate[] {
  const all: Candidate[] = [];
  for (const v of views) {
    for (const run of v.regionRuns) {
      for (const f of run.findings) {
        if (f.severity === "info") continue;
        all.push({
          findingId: f.finding_id,
          agentId: v.agentId,
          pillarId: v.pillarId,
          severity: f.severity,
          title: f.title,
          recommendation: f.recommendation.summary,
          resources: f.resource.ids.map((id) => `${f.resource.type}:${id}`),
          impactUsd: f.recommendation.estimated_impact_usd_monthly ?? null,
          tags: f.tags,
        });
      }
    }
  }
  // By the SIZE of the amount, never its sign: cost-watchdog stores a saving as a negative number and
  // commitment-scanner stores positive ones, and both lists cut from this order keep only its head.
  // Null and zero both mean "no amount" and tie, so neither outranks the other.
  const amount = (c: Candidate) => Math.abs(c.impactUsd ?? 0);
  all.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || amount(b) - amount(a));
  return all;
}

/**
 * Header tier. Everything but the two findings-derived sections, for the Overview, which shows
 * stats and cached prose and never reads a single finding body. `views` is typed at the header
 * tier on purpose: it is what stops this path reaching run.findings, since the compiler rejects
 * it rather than trusting a comment.
 */
export function buildBriefCore(views: AgentView[], now: Date): BriefCore {
  const ran = views.filter((v) => startedWithin(v, now));
  const criticals = ran.reduce((s, v) => s + v.aggregate.severityCounts.critical, 0);
  const highs = ran.reduce((s, v) => s + v.aggregate.severityCounts.high, 0);

  let costUsd: number | null = null;
  for (const v of ran) {
    if (v.pillarId !== "cost") continue;
    if (v.aggregate.identifiedUsd !== null) costUsd = (costUsd ?? 0) + v.aggregate.identifiedUsd;
  }

  const actionableTotal = views.reduce((s, v) => {
    const sc = v.aggregate.severityCounts;
    return s + (v.aggregate.actionableCount ?? sc.critical + sc.high);
  }, 0);

  const rollups = rollupPillars(views);
  // rollupPractices reads checks[], which lives on RunHeader, so this stays header tier and
  // costs no extra read. Same source the Overview ring reads, before its live overlay.
  const practices = summarizePractices(rollupPractices(views));
  const posture = overallPosture(rollups);
  const pillars: PillarLine[] = rollups
    .filter((p) => !p.comingSoon)
    .map((p) => ({
      pillarId: p.id,
      label: p.label,
      status: p.status,
      crit: p.agents.reduce((s, a) => s + a.aggregate.severityCounts.critical, 0),
      high: p.agents.reduce((s, a) => s + a.aggregate.severityCounts.high, 0),
      lesser: p.agents.reduce((s, a) => s + a.aggregate.severityCounts.medium + a.aggregate.severityCounts.low, 0),
      fullyChecked: p.agents.every((a) => startedWithin(a, now) && !hasUnverifiedCheck(a.regionRuns)),
      agentNames: p.agents.map((a) => a.displayName),
    }));

  const weekStart = weekStartOf(now);
  return {
    generatedAt: now.toISOString(),
    dateLine: weekLabelOf(weekStart),
    weekStart,
    windowDays: REPORT_WINDOW_DAYS,
    dataVersion: dataVersionOf(views),
    orgContext: orgContextOf(views),
    posture,
    practices,
    stats: {
      criticals,
      highs,
      costUsd,
      ranCount: ran.length,
      totalAgents: views.length,
      actionableTotal,
      runCostUsd: fleetRunCostUsd(views),
    },
    pillars,
  };
}

/**
 * The two findings-derived sections alone, split out from buildBriefInput so a caller that
 * already holds a header-tier core can add them without recomputing it (#243).
 *
 * That split is what lets ensureReport probe its cache from the header tier and only then, on a
 * miss, pay for the full tier. It also means the packet's counts and dataVersion come from the
 * header views while its candidates come from the full ones, which is deliberate: the header
 * tier sees every run, and the full tier drops an agent whose run body fails validation.
 */
export function briefSections(views: AgentViewFull[]): Pick<BriefInput, "candidates" | "pillarDetail"> {
  const sorted = candidatesFrom(views);
  const candidates = sorted.slice(0, MAX_CANDIDATES);

  const byPillar = new Map<PillarId, Candidate[]>();
  for (const c of sorted) {
    if (!c.pillarId) continue;
    const list = byPillar.get(c.pillarId) ?? [];
    if (list.length < PILLAR_DETAIL_PER) list.push(c);
    byPillar.set(c.pillarId, list);
  }
  const pillarDetail = [...byPillar.entries()]
    .map(([pillarId, findings]) => ({
      pillarId,
      label: PILLARS.find((p) => p.id === pillarId)!.label,
      findings,
    }))
    .sort(
      (a, b) =>
        PILLARS.findIndex((p) => p.id === a.pillarId) - PILLARS.findIndex((p) => p.id === b.pillarId),
    );

  return { candidates, pillarDetail };
}

/**
 * Full tier. The core plus the findings-derived sections the report generator ranks and the
 * model cites by finding_id. Separate entry point so the cost of parsing findings[] is visible
 * at the call site that actually needs them.
 */
export function buildBriefInput(views: AgentViewFull[], now: Date): BriefInput {
  return { ...buildBriefCore(views, now), ...briefSections(views) };
}
