// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { PracticeRing, ARC_SWATCH } from "@/components/practice-ring";
import type { PracticeCardView, PracticePillarLine } from "@/lib/practice-card";
import type { Stance } from "@/lib/stance";

function FactRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between gap-3 text-xs">
      <span className="shrink-0 text-fg-faint">{label}</span>
      <span className="truncate text-right font-medium text-fg-muted">{value}</span>
    </div>
  );
}

function PillarRow({ line }: { line: PracticePillarLine }) {
  const pct = line.checked === 0 ? 0 : (line.inPlace / line.checked) * 100;
  return (
    <div className="flex items-center gap-2 text-xs">
      <span className="w-20 shrink-0 truncate text-fg-muted">{line.label}</span>
      <span className="h-1 flex-1 overflow-hidden rounded-full bg-line">
        <span className="block h-1 rounded-full bg-status-healthy" style={{ width: `${pct}%` }} />
      </span>
      {/* A pillar nothing checked says so. "0/0" reads as a failure, and it is not one. */}
      <span className="shrink-0 font-medium tabular-nums text-fg-faint">
        {line.checked === 0 ? "not checked" : `${line.inPlace}/${line.checked}`}
      </span>
    </div>
  );
}

/**
 * The Overview's assurance headline: how much of the best-practice catalog this account is
 * actually keeping, measured against what was checked.
 *
 * Replaced "Current Stance", whose per-pillar rows counted the same findings as the five pillar
 * cards directly beneath it. These rows measure PRACTICES, which is what stops them repeating the
 * grid. Every number appears exactly once: the ring holds the denominator, the legend holds the
 * breakdown, and each unverifiable count gets its own line rather than joining either.
 */
export function BestPracticesCard({ view, stance }: { view: PracticeCardView; stance: Stance }) {
  const coverage = [
    `${stance.agentCount} agent${stance.agentCount === 1 ? "" : "s"}`,
    stance.regionCount > 0
      ? `${stance.regionCount} region${stance.regionCount === 1 ? "" : "s"}`
      : null,
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <section className="flex h-full flex-col rounded-2xl border border-line bg-surface p-5 shadow-xs">
      <Link href="/practices" className="text-sm font-bold tracking-tight text-fg hover:underline">
        Best Practices
      </Link>

      {view.unavailable ? (
        <p className="mt-3 text-xs leading-relaxed text-fg-muted">
          Your agents do not report which checks they ran yet. Take the latest agent upgrade and
          this fills in on the next scan.
        </p>
      ) : (
        <>
          <div className="mt-3.5 flex items-center gap-4">
            <PracticeRing arcs={view.arcs} checked={view.checked} />
            <ul className="space-y-1.5">
              {view.arcs.map((a) => (
                <li key={a.key} className="flex items-center gap-2 text-xs text-fg-muted">
                  <span className={`h-2 w-2 shrink-0 rounded-full ${ARC_SWATCH[a.key]}`} />
                  {a.label}
                </li>
              ))}
            </ul>
          </div>

          {/* Verified and unverifiable are never folded together, and the two unverifiable kinds
              are not folded into each other either: "could not be verified" means a check ran and
              could not confirm, "not checked" means nothing reported at all. */}
          {view.notVerified > 0 || view.notChecked > 0 ? (
            <div className="mt-2.5 space-y-0.5">
              {view.notVerified > 0 ? (
                <Link
                  href="/practices?only=gaps"
                  className="block text-xs text-fg-faint hover:underline"
                >
                  {view.notVerified} could not be verified
                </Link>
              ) : null}
              {view.notChecked > 0 ? (
                <Link href="/practices" className="block text-xs text-fg-faint hover:underline">
                  {view.notChecked} not checked
                </Link>
              ) : null}
            </div>
          ) : null}

          {view.pillars.length > 0 ? (
            <div className="mt-4 border-t border-line pt-3">
              <p className="mb-2 text-[0.625rem] font-bold uppercase tracking-wider text-fg-faint">
                By pillar
              </p>
              <div className="space-y-1.5">
                {view.pillars.map((p) => (
                  <PillarRow key={p.pillarId} line={p} />
                ))}
              </div>
            </div>
          ) : null}
        </>
      )}

      <div className="mt-4 border-t border-line pt-3">
        <div className="space-y-1.5">
          <FactRow label="Coverage" value={coverage} />
          {stance.lastScanRelative ? (
            <FactRow label="Last scan" value={stance.lastScanRelative} />
          ) : null}
          <FactRow label="Run cost" value={`$${stance.runCostUsd.toFixed(2)}`} />
        </div>
      </div>
    </section>
  );
}
