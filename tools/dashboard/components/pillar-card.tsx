// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { cn } from "@/lib/utils";
import { StatusDot } from "@/components/status-indicator";
import { SeverityBar } from "@/components/severity-bar";
import { ClearBadge } from "@/components/clear-badge";
import { findingsWord, lesserCount, NO_RUNS_DETAIL, STATUS_LABEL } from "@/lib/pillars";
import type { PillarCardView, ChipTone, HeroTone } from "@/lib/pillar-cards";

// Full class strings, never interpolated, so Tailwind's scanner keeps them.
const CHIP: Record<ChipTone, string> = {
  risk: "bg-status-risk/15 text-status-risk",
  attention: "bg-status-attention/15 text-status-attention",
  muted: "bg-fg-muted/15 text-fg-muted",
  cost: "bg-accent/15 text-accent-text",
};

const HERO: Record<HeroTone, string> = {
  risk: "text-status-risk",
  attention: "text-status-attention",
  cost: "text-accent-text",
  neutral: "text-fg",
};

function ChipRow({ chips }: { chips: PillarCardView["agents"][number]["chips"] }) {
  if (chips.length === 0) return null;
  return (
    <span className="flex items-center gap-1">
      {chips.map((c) => (
        <span
          key={c.label}
          className={cn("rounded-full px-1.5 py-0.5 text-[0.625rem] font-bold leading-tight", CHIP[c.tone])}
        >
          {c.label}
        </span>
      ))}
    </span>
  );
}

/** One pillar rollup: status dot, hero metric, severity bar, then a row per agent.
 *  The border is intentionally status-neutral; status reads from the dot and hero color. */
export function PillarCard({ card }: { card: PillarCardView }) {
  if (!card.deployed) {
    return (
      <Link
        href="/accounts"
        className="block rounded-2xl border border-dashed border-line bg-surface p-3.5 opacity-70 transition-all hover:opacity-100"
      >
        <div className="flex items-center gap-2">
          <StatusDot status="none" className="h-2 w-2" />
          <span className="text-xs font-extrabold uppercase tracking-wider text-fg-muted">
            {card.label}
          </span>
        </div>
        <p className="mt-3 text-lg font-extrabold tracking-tight text-fg-muted">{STATUS_LABEL.none}</p>
        <p className="mt-1.5 text-xs leading-relaxed text-fg-faint">
          {NO_RUNS_DETAIL}
        </p>
        <p className="mt-2.5 text-xs font-bold text-accent-text">Manage connections</p>
      </Link>
    );
  }

  // Status, not counts: a failed run can report zero criticals and highs and must not read as
  // healthy, and a pillar whose agents have never run derives status "none", never "healthy".
  // card.status already drives the StatusDot below, so this is the same value, not a second one.
  //
  // `allAgentsRan` is the second half, and it is about the ROLL-UP rather than any one agent:
  // worstStatus ranks "healthy" above "none", so one clean agent beside two that have never run
  // rolls the pillar up to "healthy". Without this the badge, tint and green band all fired on a
  // card whose own agent rows read "No runs yet". The status is deliberately not changed (the
  // StatusDot, pillarChips and overallPosture all share that ranking); only the treatment is
  // withheld, so the dot still shows green while the card stops claiming a clean scan.
  //
  // `allAgentsCurrent` is the third (#788), the same shape: a clean run past twice its schedule,
  // a paused schedule, or an agent no longer deployed is not evidence about the account today, and
  // Fleet already lists each of those as needing attention. The row notes say which.
  //
  // `allAgentsVerified` is the fourth (#903): a check that crashed or was refused an AWS read has
  // verified nothing, so its silence is not a clean scan. The row note says "Couldn't check
  // everything".
  //
  // Open findings are the fifth, as on Fleet's agent card: "healthy" means nothing critical or
  // high, so a medium finding stood under a tick that hid its count.
  const isHealthy =
    card.status === "healthy" &&
    card.allAgentsRan &&
    card.allAgentsCurrent &&
    card.allAgentsVerified &&
    lesserCount(card.severityCounts) === 0;

  return (
    <div
      className={cn(
        "rounded-2xl border border-line bg-surface p-3.5 shadow-xs",
        isHealthy && "border-status-healthy/40 bg-status-healthy/5",
      )}
    >
      <div className="flex items-center gap-2">
        <StatusDot status={card.status} className="h-2 w-2" />
        <Link
          href={card.href}
          className="text-xs font-extrabold uppercase tracking-wider text-fg hover:text-accent-text hover:underline"
        >
          {card.label}
        </Link>
        {isHealthy && card.heroTone !== "cost" ? (
          <ClearBadge className="ml-auto" />
        ) : (
          <span className="ml-auto flex shrink-0 items-baseline gap-1">
            {/* The cost hero reads "identified <amount>"; every other pillar reads
                "<count> critical", so the label leads only here. */}
            {card.heroTone === "cost" && card.hero.label ? (
              <span className="text-xs font-bold text-fg-muted">{card.hero.label}</span>
            ) : null}
            <span className={cn("text-xl font-extrabold tracking-tight", HERO[card.heroTone])}>
              {card.hero.value}
            </span>
            {card.heroTone !== "cost" && card.hero.label ? (
              <span className="text-xs font-bold text-fg-muted">{card.hero.label}</span>
            ) : null}
          </span>
        )}
      </div>

      <SeverityBar counts={card.severityCounts} variant="bar" clear={isHealthy} className="mt-2.5" />

      <p className="mt-1.5 text-xs text-fg-muted">
        {card.findingsCount} {findingsWord(card.findingsCount)} · {card.agentCount} agent
        {card.agentCount === 1 ? "" : "s"} ·{" "}
        {card.regionCount} region{card.regionCount === 1 ? "" : "s"}
        {card.lastRunRelative ? <span className="text-fg-faint"> · {card.lastRunRelative}</span> : null}
      </p>

      <div className="mt-2 border-t border-line pt-1">
        {card.agents.map((a) => (
          <Link
            key={a.agentId}
            href={a.href}
            className="flex items-center gap-2 rounded-lg px-1.5 py-2 transition-colors hover:bg-accent/5"
          >
            <span className="min-w-0 truncate text-xs font-semibold text-fg">{a.displayName}</span>
            <span className="ml-auto flex shrink-0 items-center gap-1.5">
              {a.note ? (
                <span className="text-[0.625rem] font-semibold text-fg-faint">{a.note}</span>
              ) : null}
              <ChipRow chips={a.chips} />
            </span>
            <span className="shrink-0 text-xs text-fg-faint" aria-hidden>
              ›
            </span>
          </Link>
        ))}
      </div>
    </div>
  );
}
