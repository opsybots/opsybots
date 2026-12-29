// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { PillarCard } from "@/components/pillar-card";
import { findingsWord } from "@/lib/pillars";
import type { PillarCardView } from "@/lib/pillar-cards";

/** The five pillar cards plus the doorway to the full agents view, three across.
 *  The doorway points at /fleet: /agents is a redirect now, and going through it costs a hop. */
export function PillarGrid({
  cards,
  agentCount,
  findingsCount,
}: {
  cards: PillarCardView[];
  agentCount: number;
  findingsCount: number;
}) {
  return (
    <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
      {cards.map((c) => (
        <PillarCard key={c.id} card={c} />
      ))}
      <Link
        href="/fleet"
        className="block rounded-2xl border border-dashed border-line bg-surface p-3.5 transition-all hover:border-accent/40 hover:shadow-md"
      >
        <span className="text-xs font-extrabold uppercase tracking-wider text-fg-muted">
          Fleet
        </span>
        <p className="mt-3">
          <span className="text-xl font-extrabold tracking-tight text-fg">{agentCount}</span>
          <span className="ml-1 text-xs font-bold text-fg-muted">
            agents · {findingsCount} {findingsWord(findingsCount)}
          </span>
        </p>
        <p className="mt-1.5 text-xs leading-relaxed text-fg-faint">
          Filter, compare and drill into every agent individually.
        </p>
        <p className="mt-2.5 text-xs font-bold text-accent-text">
          Go to Fleet{" "}
          <span aria-hidden>›</span>
        </p>
      </Link>
    </div>
  );
}
