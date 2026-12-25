// SPDX-License-Identifier: Apache-2.0
// View model for the Overview's Best Practices card. Pure leaf: no I/O, no server-only, no app
// imports beyond types and the practices module it summarises. The card's job is the spec's
// framing decision made visible: a score against what was actually checked, with everything
// unverifiable stated separately rather than folded into a pass or a failure.
import {
  everyPracticeUnchecked,
  groupPracticesByPillar,
  summarizePractices,
  type PracticeRow,
} from "@/lib/practices";
import type { PillarId } from "@/lib/pillars";

export type PracticeArcKey = "inPlace" | "gaps" | "accepted";

export interface PracticeArc {
  key: PracticeArcKey;
  count: number;
  /** Full legend text, count included, so the component composes no copy of its own. */
  label: string;
}

export interface PracticePillarLine {
  pillarId: PillarId;
  label: string;
  inPlace: number;
  /** This pillar's OWN checked count, the denominator its progress track fills against. Zero
   *  means nothing in this pillar was checked, which the card states rather than drawing 0/0. */
  checked: number;
}

export interface PracticeCardView {
  /** in place + gaps + accepted. The number in the middle of the ring, and the one the score is
   *  read against. notVerified and notChecked are deliberately outside it. */
  checked: number;
  /** Always three, always in ring order, zero counts included: the legend must not reorder or
   *  change length as an account's posture changes. */
  arcs: PracticeArc[];
  /** Checked and could not be confirmed. */
  notVerified: number;
  /** Nothing reported at all. A DIFFERENT claim from notVerified, and never merged with it. */
  notChecked: number;
  pillars: PracticePillarLine[];
  /** No agent anywhere reported a check, so the fleet predates the checks[] field. The card says
   *  so instead of drawing an empty ring, mirroring what /practices does with its whole page. */
  unavailable: boolean;
}

export function buildPracticeCard(rows: PracticeRow[]): PracticeCardView {
  const counts = summarizePractices(rows);
  return {
    checked: counts.inPlace + counts.gaps + counts.accepted,
    arcs: [
      { key: "inPlace", count: counts.inPlace, label: `${counts.inPlace} with no gaps` },
      {
        key: "gaps",
        count: counts.gaps,
        label: `${counts.gaps} ${counts.gaps === 1 ? "gap" : "gaps"}`,
      },
      { key: "accepted", count: counts.accepted, label: `${counts.accepted} accepted` },
    ],
    notVerified: counts.notVerified,
    notChecked: counts.notChecked,
    // Reuses /practices' own grouping, so pillar order and labels cannot drift between the card
    // and the page it summarises.
    pillars: groupPracticesByPillar(rows).map((g) => ({
      pillarId: g.pillarId,
      label: g.label,
      inPlace: g.counts.inPlace,
      checked: g.counts.inPlace + g.counts.gaps + g.counts.accepted,
    })),
    unavailable: everyPracticeUnchecked(rows),
  };
}
