// SPDX-License-Identifier: Apache-2.0
// Card view models for the Overview's pillar grid.
//
// Pure leaf: no I/O, no server-only, no app imports beyond types, formatters, the shared
// status wording (STATUS_LABEL, lib/pillars.ts) and Fleet's staleness rule (lib/fleet/currency.ts,
// itself pure). Everything
// here reads AgentView.aggregate, which is populated at the HEADER parse tier, so the Overview
// still never parses a finding body. Do not reach for findings[] from this module.
import type { PillarRollup, PillarId, AgentView, AgentStatus } from "@/lib/pillars";
import { findingsWord, STATUS_LABEL } from "@/lib/pillars";
import { SEVERITY_ORDER } from "@/lib/findings";
import type { SeverityCounts } from "@/lib/schema/findings";
import { formatRelativeTo, formatUsdMonthly } from "@/lib/format";
import { currencyGap, currencyNote } from "@/lib/fleet/currency";
import { hasUnverifiedCheck, UNVERIFIED_NOTE } from "@/lib/check-coverage";

/**
 * Display order for the Overview grid.
 *
 * Deliberately NOT the PILLARS registry order: lib/stance.ts derives Current Stance's
 * "Posture by pillar" list from PILLARS, so reordering that array would silently reorder
 * a panel this work must not touch. Static rather than severity-sorted so a card never
 * moves as posture changes.
 */
export const OVERVIEW_PILLAR_ORDER: PillarId[] = [
  "security",
  "operations",
  "cost",
  "availability",
  "performance",
];

export type ChipTone = "risk" | "attention" | "muted" | "cost";
export type HeroTone = "risk" | "attention" | "cost" | "neutral";

export interface Chip {
  label: string;
  tone: ChipTone;
}

export interface PillarCardAgent {
  agentId: string;
  displayName: string;
  href: string;
  chips: Chip[];
  /** Set when the agent has a status worth calling out (no runs yet, scan failed). Chips are
   *  empty only when there is nothing countable; a failed or no-runs agent with countable
   *  findings still shows both the note and the chips. */
  note: string | null;
}

export interface PillarCardView {
  id: PillarId;
  label: string;
  href: string;
  status: AgentStatus;
  /** False when no agent for this pillar is deployed in the account. */
  deployed: boolean;
  /**
   * True only when every agent in this pillar has at least one run to report.
   *
   * `worstStatus` ranks "healthy" above "none", so a pillar holding one clean agent and two that
   * have never run rolls up to "healthy" (lib/pillars.ts). That ranking is shared with the
   * StatusDot, pillarChips and overallPosture and is deliberately left alone, so this flag is
   * what lets PillarCard withhold the healthy TREATMENT (badge, tint, green band) from a card
   * that simultaneously lists "No runs yet" against some of its agents. Two agents on different
   * cadences, or a fleet upgrade that adds one, both produce that shape inside a scan cycle.
   *
   * Vacuously true for a pillar with no agents at all, which cannot mislead: an undeployed
   * pillar's status is "none", so nothing gated on "healthy" reads this flag there.
   */
  allAgentsRan: boolean;
  /**
   * True only when every agent in this pillar is current by Fleet's rule (lib/fleet/currency.ts):
   * deployed, not paused, and its newest run inside twice its schedule (#788).
   *
   * The same shape as `allAgentsRan`, for the same reason: the status is left alone, and only the
   * healthy TREATMENT is withheld. Without it a clean run from 90 days ago, or the findings an agent
   * removed from the stack left in S3, painted exactly like this morning's clean run, while Fleet
   * listed the same agent as stale or not deployed. Recency was meant to ride on the "Holding N
   * days" streak (UX refresh spec section 10), which is still unbuilt; the streak would only say
   * how long, so it could not stop a stale run reading healthy in the meantime.
   */
  allAgentsCurrent: boolean;
  /**
   * True only when no agent in this pillar holds a check that could not be verified: it crashed,
   * or an AWS read it needs was refused (#903). The fourth condition, the same shape as
   * `allAgentsCurrent`: a refused read leaves the check unproven, so a card with no findings from
   * it must not read as a clean scan. A run that predates `checks` is unknown, not unverified.
   */
  allAgentsVerified: boolean;
  hero: { value: string; label: string };
  heroTone: HeroTone;
  severityCounts: SeverityCounts;
  findingsCount: number;
  agentCount: number;
  regionCount: number;
  lastRunRelative: string | null;
  agents: PillarCardAgent[];
}

/** The severities a chip can name. An informational one is not a finding to act on, so it has none. */
const CHIP_SEVERITIES = ["critical", "high", "medium", "low"] as const;
type ChipSeverity = (typeof CHIP_SEVERITIES)[number];

const SEVERITY_ABBREV: Record<ChipSeverity, string> = {
  critical: "crit",
  high: "high",
  medium: "med",
  low: "low",
};

const SEVERITY_TONE: Record<ChipSeverity, ChipTone> = {
  critical: "risk",
  high: "attention",
  medium: "muted",
  low: "muted",
};

/** Chips shown before the overflow chip. Three total is the hard ceiling on a row. */
const CHIP_BUDGET = 2;

function emptyCounts(): SeverityCounts {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function sumSeverity(agents: AgentView[]): SeverityCounts {
  const total = emptyCounts();
  for (const a of agents) {
    for (const k of SEVERITY_ORDER) total[k] += a.aggregate.severityCounts[k];
  }
  return total;
}

function distinctRegionCount(agents: AgentView[]): number {
  const seen = new Set<string>();
  for (const a of agents) for (const r of a.aggregate.regions) seen.add(r);
  return seen.size;
}

function latestRunIso(agents: AgentView[]): string | null {
  let best: string | null = null;
  for (const a of agents) {
    const iso = a.aggregate.lastRunAt;
    if (!iso) continue;
    if (best === null || new Date(iso) > new Date(best)) best = iso;
  }
  return best;
}

/**
 * Severity chips for one agent row, capped so a row cannot overflow at three columns.
 * The overflow chip counts remaining FINDINGS, not remaining severity classes: a 1/1/1/1
 * agent reads "1 crit, 1 high, 2 more".
 */
export function agentChips(view: AgentView, kind: "issues" | "cost"): Chip[] {
  const chips: Chip[] = [];
  if (kind === "cost" && view.aggregate.identifiedUsd !== null) {
    chips.push({ label: formatUsdMonthly(view.aggregate.identifiedUsd), tone: "cost" });
  }
  const counts = view.aggregate.severityCounts;
  let hidden = 0;
  for (const k of CHIP_SEVERITIES) {
    const n = counts[k];
    if (n === 0) continue;
    if (chips.length < CHIP_BUDGET) {
      chips.push({ label: `${n} ${SEVERITY_ABBREV[k]}`, tone: SEVERITY_TONE[k] });
    } else {
      hidden += n;
    }
  }
  if (hidden > 0) chips.push({ label: `${hidden} more`, tone: "muted" });
  return chips;
}

function agentNote(view: AgentView, now: Date): string | null {
  if (view.status === "failed") return "Scan failed";
  if (view.regionRuns.length === 0) return "No runs yet";
  const gap = currencyGap(currencyInput(view), now.getTime());
  if (gap) return currencyNote(gap, view.aggregate.lastRunAt, now);
  return hasUnverifiedCheck(view.regionRuns) ? UNVERIFIED_NOTE : null;
}

function currencyInput(view: AgentView) {
  return { lambda: view.lambda, schedules: view.schedules, lastRunAt: view.aggregate.lastRunAt };
}

function buildAgentRow(view: AgentView, kind: "issues" | "cost", now: Date): PillarCardAgent {
  const note = agentNote(view, now);
  const hasNothingCountable = view.aggregate.findingsCount === 0;
  return {
    agentId: view.agentId,
    displayName: view.displayName,
    href: `/agents/${view.agentId}`,
    chips: note && hasNothingCountable ? [] : agentChips(view, kind),
    note,
  };
}

/**
 * The zero-findings hero value, status-aware. The wording comes from STATUS_LABEL in
 * lib/pillars.ts, the one map the StatusPill reads too: these three strings used to be mirrored
 * here as literals, with nothing tying the copies together.
 *
 * Only "failed" / "none" / "healthy" are handled by name. "risk" and "attention" are unreachable
 * at this call site: buildHero only reaches its zero-findings branch after its own
 * counts.critical > 0 and counts.high > 0 branches have both already returned, which means every
 * agent in the pillar has zero critical and zero high findings, and worstStatus can only rank a
 * pillar "risk" or "attention" from an agent whose OWN critical/high count is what produced it.
 * They fall back to "Healthy" below, same as "healthy" itself, because AgentStatus is not typed
 * narrowly enough to exclude them, not because they carry independent meaning here.
 */
function zeroFindingsHeroValue(status: AgentStatus, ranCurrentVerified: boolean): string {
  if (status === "failed") return STATUS_LABEL.failed;
  if (status === "none") return STATUS_LABEL.none;
  // Some agents ran clean and some have not run at all, or ran too long ago to count, or are no
  // longer deployed. "Healthy" would be the same claim the badge is being withheld for, in the
  // loudest text on the card, next to a row saying why; the finding count is the one thing that
  // IS true of what actually ran.
  if (!ranCurrentVerified) return "No findings";
  return STATUS_LABEL.healthy;
}

function buildHero(
  kind: "issues" | "cost",
  agents: AgentView[],
  counts: SeverityCounts,
  findingsCount: number,
  status: AgentStatus,
  ranCurrentVerified: boolean,
): { hero: { value: string; label: string }; heroTone: HeroTone } {
  if (kind === "cost" && agents.some((a) => a.aggregate.identifiedUsd !== null)) {
    const total = agents.reduce((sum, a) => sum + (a.aggregate.identifiedUsd ?? 0), 0);
    return { hero: { value: formatUsdMonthly(total), label: "identified" }, heroTone: "cost" };
  }
  if (counts.critical > 0) {
    return { hero: { value: `${counts.critical}`, label: "critical" }, heroTone: "risk" };
  }
  if (counts.high > 0) {
    return { hero: { value: `${counts.high}`, label: "high" }, heroTone: "attention" };
  }
  if (findingsCount > 0) {
    return { hero: { value: `${findingsCount}`, label: findingsWord(findingsCount) }, heroTone: "neutral" };
  }
  // Status, not an unconditional "Healthy": a failed run, a never-run pillar and a partly-scanned
  // one can all land here with zero findings, and the badge that would otherwise replace this text
  // (PillarCard, gated on status === "healthy", allAgentsRan, allAgentsCurrent AND allAgentsVerified) fires for none
  // of them, so the hero text is what a viewer actually reads on exactly those cards. A pillar with
  // a stale or removed agent lands here too.
  return {
    hero: { value: zeroFindingsHeroValue(status, ranCurrentVerified), label: "" },
    heroTone: "neutral",
  };
}

/** Turn pillar rollups into ordered card view models. Pillars absent from the input are
 *  skipped rather than faked, so a caller passing a subset gets a shorter grid. */
export function buildPillarCards(rollups: PillarRollup[], now: Date): PillarCardView[] {
  const byId = new Map(rollups.map((r) => [r.id, r]));
  const cards: PillarCardView[] = [];
  for (const id of OVERVIEW_PILLAR_ORDER) {
    const r = byId.get(id);
    if (!r) continue;
    const agents = r.agents;
    const deployed = agents.length > 0;
    const counts = sumSeverity(agents);
    const findingsCount = agents.reduce((sum, a) => sum + a.aggregate.findingsCount, 0);
    const iso = latestRunIso(agents);
    const allAgentsRan = agents.every((a) => a.regionRuns.length > 0);
    const allAgentsCurrent = agents.every(
      (a) => currencyGap(currencyInput(a), now.getTime()) === null,
    );
    const allAgentsVerified = agents.every((a) => !hasUnverifiedCheck(a.regionRuns));
    const { hero, heroTone } = deployed
      ? buildHero(
          r.kind,
          agents,
          counts,
          findingsCount,
          r.status,
          allAgentsRan && allAgentsCurrent && allAgentsVerified,
        )
      : { hero: { value: STATUS_LABEL.none, label: "" }, heroTone: "neutral" as HeroTone };
    cards.push({
      id: r.id,
      label: r.label,
      // /fleet, not /agents: the old index is a `redirect("/fleet")` now, and a Next redirect
      // does not carry the query string, so `/agents?pillar=security` landed on an unfiltered
      // Fleet page. `AgentsExplorer` validates `pillar` against its chip ids, so an unknown
      // value degrades to "All" rather than an empty grid.
      href: `/fleet?pillar=${r.id}`,
      status: r.status,
      deployed,
      allAgentsRan,
      allAgentsCurrent,
      allAgentsVerified,
      hero,
      heroTone,
      severityCounts: counts,
      findingsCount,
      agentCount: agents.length,
      regionCount: distinctRegionCount(agents),
      lastRunRelative: iso ? formatRelativeTo(iso, now) : null,
      agents: agents.map((a) => buildAgentRow(a, r.kind, now)),
    });
  }
  return cards;
}
