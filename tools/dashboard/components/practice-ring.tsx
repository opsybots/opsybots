// SPDX-License-Identifier: Apache-2.0
import type { PracticeArc, PracticeArcKey } from "@/lib/practice-card";
import { cn } from "@/lib/utils";

/** One colour per arc, shared with the card's legend swatches so the two cannot drift. */
export const ARC_SWATCH: Record<PracticeArcKey, string> = {
  inPlace: "bg-status-healthy",
  gaps: "bg-status-risk",
  // Accepted is a deliberate decision, not a warning, so it takes the neutral token rather than
  // the amber one: colouring it as attention would make an account that triaged its risks look
  // worse than one that never looked.
  accepted: "bg-status-idle",
};

const ARC_STROKE: Record<PracticeArcKey, string> = {
  inPlace: "stroke-status-healthy",
  gaps: "stroke-status-risk",
  accepted: "stroke-status-idle",
};

const SIZE = 84;
const R = 36;
const STROKE = 9;
const C = 2 * Math.PI * R;
/** Blank between two arcs. Drawn edge to edge, the last one overran the first in a jagged wedge. */
const GAP = 2;

/**
 * The score, as one ring over the checked total.
 *
 * Arcs are sized by count rather than normalised per arc, so the ring is a picture of the same
 * numbers the legend spells out. The centre carries the DENOMINATOR, not the score: "37 checked"
 * is what makes "22 with no gaps" beside it mean anything, and it is the number the framing decision
 * turns on, since everything unverifiable sits outside that total on its own line.
 */
export function PracticeRing({
  arcs,
  checked,
  className,
}: {
  arcs: PracticeArc[];
  checked: number;
  className?: string;
}) {
  const inPlace = arcs.find((a) => a.key === "inPlace")?.count ?? 0;
  const gap = arcs.filter((a) => a.count > 0).length > 1 ? GAP : 0;
  let offset = 0;
  return (
    // Sized in rem, not px, so the ring scales with the wide-screen root size (globals.css) along
    // with the count and label inside it. SIZE stays the viewBox's own unit.
    <div
      className={cn("relative shrink-0", className)}
      style={{ width: `${SIZE / 16}rem`, height: `${SIZE / 16}rem` }}
    >
      <svg
        viewBox={`0 0 ${SIZE} ${SIZE}`}
        width="100%"
        height="100%"
        role="img"
        aria-label={`${inPlace} of ${checked} checked practices with no gaps`}
      >
        <g transform={`rotate(-90 ${SIZE / 2} ${SIZE / 2})`} fill="none" strokeWidth={STROKE}>
          {/* The empty track, for when there is nothing to draw over it. */}
          {checked === 0 ? <circle cx={SIZE / 2} cy={SIZE / 2} r={R} className="stroke-line" /> : null}
          {arcs.map((a) => {
            // A zero-count arc is skipped rather than drawn at length 0: the browser still paints
            // the line cap, which reads as a sliver of a category that is not there.
            if (a.count === 0 || checked === 0) return null;
            const len = (a.count / checked) * C;
            // Never thinner than a hairline, so one practice in a hundred still shows.
            const drawn = Math.max(len - gap, 1);
            const dashOffset = -(offset + gap / 2);
            offset += len;
            return (
              <circle
                key={a.key}
                cx={SIZE / 2}
                cy={SIZE / 2}
                r={R}
                className={ARC_STROKE[a.key]}
                strokeDasharray={`${drawn} ${C - drawn}`}
                strokeDashoffset={dashOffset}
              />
            );
          })}
        </g>
      </svg>
      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-xl font-extrabold leading-none tracking-tight tabular-nums text-fg">
          {checked}
        </span>
        {/* Lower case on purpose: in capitals the word was as wide as the hole in the ring. */}
        <span className="mt-0.5 text-[0.6875rem] font-medium text-fg-faint">checked</span>
      </div>
    </div>
  );
}
