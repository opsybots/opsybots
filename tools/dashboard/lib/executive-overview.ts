// SPDX-License-Identifier: Apache-2.0
// View model for the Overview's Executive mode: each pillar's posture at a glance, with no agent in
// sight. The Technical view keeps the pillar grid with its agent rows; this is the same truth
// worded for a reader who will never open an agent.
//
// Pure leaf. It reads the PillarCardView the Technical grid already builds (header tier) and the
// Best Practices card's view (full tier, streamed in later). It derives no status of its own:
// every claim a tile makes is one the pillar card already makes, including the five conditions
// PillarCard withholds its healthy treatment on, so the two modes can never disagree about
// whether a pillar is clean.
import type { PillarCardView } from "@/lib/pillar-cards";
import type { PracticeCardView } from "@/lib/practice-card";
import type { PillarId } from "@/lib/pillars";
import { lesserCount, NO_RUNS_DETAIL, STATUS_LABEL } from "@/lib/pillars";

/** The tile's colour. "muted" is everything that is neither a finding nor a verified clean scan. */
export type ExecTone = "risk" | "attention" | "healthy" | "muted";

/** Same as ExecTone, plus the cost pillar's savings figure, which is teal whatever the status. */
export type ExecFigureTone = ExecTone | "cost";

export interface ExecFigure {
  value: string;
  /** "/mo" on a savings figure, set smaller beside the value so a long amount still fits. */
  unit: string | null;
  label: string;
}

export interface ExecPillarTile {
  id: PillarId;
  label: string;
  href: string;
  deployed: boolean;
  tone: ExecTone;
  statusLabel: string;
  /** Null when no number would be honest: a failed scan with nothing countable, no runs, or no
   *  agent at all. A zero there would read as a clean result. `detail` says why instead. */
  figure: ExecFigure | null;
  figureTone: ExecFigureTone;
  detail: string | null;
}

/** A healthy-status pillar where some agent never ran or a check could not be verified. */
export const PARTLY_CHECKED = "Partly checked";
/** A healthy-status pillar whose clean result is older than its schedule allows (#788). */
export const OUT_OF_DATE = "Out of date";
/** A healthy-status pillar with medium or low findings open. The figure under it says how many. */
export const NOTHING_URGENT = "Nothing urgent";

function plural(n: number, one: string, many: string): string {
  return n === 1 ? one : many;
}

function toneOf(card: PillarCardView): { tone: ExecTone; statusLabel: string } {
  switch (card.status) {
    case "risk":
    case "failed":
      return { tone: "risk", statusLabel: STATUS_LABEL[card.status] };
    case "attention":
      return { tone: "attention", statusLabel: STATUS_LABEL.attention };
    case "none":
      return { tone: "muted", statusLabel: STATUS_LABEL.none };
    case "healthy":
      // A clean result counts as Healthy only under all five of PillarCard's conditions. Never
      // having run is the broader gap, so it names the tile before staleness does.
      if (!card.allAgentsRan || !card.allAgentsVerified) {
        return { tone: "muted", statusLabel: PARTLY_CHECKED };
      }
      if (!card.allAgentsCurrent) return { tone: "muted", statusLabel: OUT_OF_DATE };
      if (lesserCount(card.severityCounts) > 0) return { tone: "muted", statusLabel: NOTHING_URGENT };
      return { tone: "healthy", statusLabel: STATUS_LABEL.healthy };
  }
}

function savingsFigure(card: PillarCardView): ExecFigure | null {
  if (card.heroTone !== "cost") return null;
  const m = card.hero.value.match(/^(.*?)(\/mo)$/);
  return {
    value: m ? m[1]! : card.hero.value,
    unit: m ? m[2]! : null,
    label: "savings identified",
  };
}

function severityFigure(card: PillarCardView): ExecFigure | null {
  const { critical, high } = card.severityCounts;
  if (critical > 0) {
    return {
      value: `${critical}`,
      unit: null,
      label: plural(critical, "critical issue", "critical issues"),
    };
  }
  if (high > 0) {
    return {
      value: `${high}`,
      unit: null,
      label: plural(high, "high-severity issue", "high-severity issues"),
    };
  }
  const lesser = lesserCount(card.severityCounts);
  if (lesser > 0) {
    return {
      value: `${lesser}`,
      unit: null,
      label: plural(lesser, "medium or low issue", "medium or low issues"),
    };
  }
  // Zero is a fact about what ran. A failed scan or one that never ran has no such fact to state.
  if (card.status === "failed" || card.status === "none") return null;
  return { value: "0", unit: null, label: "critical or high issues" };
}

function detailOf(card: PillarCardView): string | null {
  if (card.status === "failed") return "The latest scan did not finish.";
  if (card.status === "none") return "No scan has run yet.";
  return null;
}

/** One tile per pillar card, in the order given (OVERVIEW_PILLAR_ORDER, the grid's own). */
export function buildExecTiles(cards: PillarCardView[]): ExecPillarTile[] {
  return cards.map((card) => {
    if (!card.deployed) {
      return {
        id: card.id,
        label: card.label,
        href: "/accounts",
        deployed: false,
        tone: "muted",
        statusLabel: STATUS_LABEL.none,
        figure: null,
        figureTone: "muted",
        detail: NO_RUNS_DETAIL,
      };
    }
    const { tone, statusLabel } = toneOf(card);
    const savings = savingsFigure(card);
    const figure = savings ?? severityFigure(card);
    return {
      id: card.id,
      label: card.label,
      href: card.href,
      deployed: true,
      tone,
      statusLabel,
      figure,
      figureTone: savings ? "cost" : tone,
      detail: figure ? null : detailOf(card),
    };
  });
}

/** Account-wide critical and high counts, summed from the same cards the tiles read, so the
 *  headline and the tiles can never disagree. */
export function execTotals(cards: PillarCardView[]): { critical: number; high: number } {
  let critical = 0;
  let high = 0;
  for (const c of cards) {
    if (!c.deployed) continue;
    critical += c.severityCounts.critical;
    high += c.severityCounts.high;
  }
  return { critical, high };
}

/** One pillar's practices line off the Best Practices card's view. Null when the card has no
 *  line for it, or when the fleet predates the checks field and nothing can be said. */
export function execPracticeLine(
  view: PracticeCardView,
  pillarId: PillarId,
): { inPlace: number; checked: number } | null {
  if (view.unavailable) return null;
  const line = view.pillars.find((p) => p.pillarId === pillarId);
  return line ? { inPlace: line.inPlace, checked: line.checked } : null;
}

/** The account-wide practices fact for the headline: in place over CHECKED, the ring's own
 *  denominator, so the headline says what the Best Practices card says. */
export function execPracticeTotal(view: PracticeCardView): { inPlace: number; checked: number } | null {
  if (view.unavailable) return null;
  const inPlace = view.arcs.find((a) => a.key === "inPlace")?.count ?? 0;
  return { inPlace, checked: view.checked };
}
