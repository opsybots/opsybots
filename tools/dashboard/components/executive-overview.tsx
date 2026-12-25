// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { cn } from "@/lib/utils";
import { SunIcon } from "@/components/weekly-brief";
import { Skeleton } from "@/components/ui/skeleton";
import { buildBriefActions } from "@/lib/brief-actions";
import {
  buildExecTiles,
  execPracticeLine,
  execPracticeTotal,
  execTotals,
  type ExecFigureTone,
  type ExecPillarTile,
  type ExecTone,
} from "@/lib/executive-overview";
import type { OverviewBrief } from "@/lib/brief-ensure";
import type { PillarCardView } from "@/lib/pillar-cards";
import type { PracticeCardView } from "@/lib/practice-card";

/** The Best Practices view once it has streamed in, "loading" while it has not, and null when
 *  it cannot be read. Loading draws placeholders; null draws nothing. */
export type ExecPractices = PracticeCardView | "loading" | null;

export interface ExecutiveOverviewProps {
  cards: PillarCardView[];
  overview: OverviewBrief;
  /** Said when the brief has no prose this week: the mechanical posture headline. */
  fallbackVerdict: string;
  practices: ExecPractices;
}

// Full class strings, never interpolated, so Tailwind's scanner keeps them. Each tile carries its
// pillar's status as a faint wash over the surface plus a border, and always a word and a dot too,
// so colour is never the only cue.
const TILE: Record<ExecTone, string> = {
  risk: "border-status-risk/35 bg-linear-to-b from-status-risk/10 to-status-risk/[0.02] hover:border-status-risk/60",
  attention:
    "border-status-attention/40 bg-linear-to-b from-status-attention/10 to-status-attention/[0.02] hover:border-status-attention/70",
  healthy:
    "border-status-healthy/35 bg-linear-to-b from-status-healthy/10 to-status-healthy/[0.02] hover:border-status-healthy/60",
  muted: "border-line hover:border-accent/40",
};

const DOT: Record<ExecTone, string> = {
  risk: "bg-status-risk",
  attention: "bg-status-attention",
  healthy: "bg-status-healthy",
  muted: "bg-status-idle",
};

const FIGURE: Record<ExecFigureTone, string> = {
  risk: "text-status-risk",
  attention: "text-status-attention-text",
  healthy: "text-status-healthy",
  muted: "text-fg",
  cost: "text-accent-text",
};

function Fact({
  value,
  label,
  tone,
}: {
  value: React.ReactNode;
  label: string;
  tone: ExecFigureTone;
}) {
  // The label leads in the DOM so a screen reader hears "critical, 0"; it sits under the value
  // visually.
  return (
    <div className="flex min-w-0 flex-col-reverse">
      <dt className="mt-0.5 text-sm text-fg-muted">{label}</dt>
      <dd className={cn("text-3xl font-bold tracking-tight tabular-nums", FIGURE[tone])}>{value}</dd>
    </div>
  );
}

function Headline({
  overview,
  fallbackVerdict,
  totals,
  practices,
}: {
  overview: OverviewBrief;
  fallbackVerdict: string;
  totals: { critical: number; high: number };
  practices: ExecPractices;
}) {
  const verdict = overview.executive?.verdict ?? fallbackVerdict;
  const practiceTotal =
    practices && practices !== "loading" ? execPracticeTotal(practices) : null;
  return (
    <section className="rounded-2xl border border-accent/25 bg-linear-to-br from-accent/15 via-accent/5 to-transparent p-6 shadow-xs">
      <div className="flex items-center gap-2">
        <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-accent/15 text-accent-text">
          <SunIcon />
        </span>
        <h2 className="text-sm font-bold tracking-tight text-fg">Weekly Brief</h2>
        <span className="ml-auto text-sm font-medium text-fg-faint">{overview.input.dateLine}</span>
      </div>
      <div className="mt-5 flex flex-col gap-6 xl:flex-row xl:items-end xl:justify-between xl:gap-12">
        <p className="max-w-[48ch] text-xl font-semibold leading-snug tracking-tight text-balance text-fg md:text-2xl">
          {verdict}
        </p>
        <dl className="flex shrink-0 flex-wrap gap-x-10 gap-y-4">
          <Fact
            value={totals.critical}
            label="critical"
            tone={totals.critical > 0 ? "risk" : "muted"}
          />
          <Fact value={totals.high} label="high" tone={totals.high > 0 ? "attention" : "muted"} />
          {practices === "loading" ? (
            <div aria-hidden>
              <Skeleton className="h-9 w-24" />
              <Skeleton className="mt-1.5 h-4 w-32" />
            </div>
          ) : practiceTotal ? (
            <Fact
              value={
                <>
                  {practiceTotal.inPlace}
                  <span className="text-xl font-semibold text-fg-faint"> of {practiceTotal.checked}</span>
                </>
              }
              label="practices with no gaps"
              tone="muted"
            />
          ) : null}
        </dl>
      </div>
    </section>
  );
}

function PracticeLine({ tile, practices }: { tile: ExecPillarTile; practices: ExecPractices }) {
  if (!tile.deployed || practices === null) return null;
  // The bar comes last so every tile's bar sits on the same line whether or not the text above it
  // wraps; the tile is a column with this block pushed to its foot.
  if (practices === "loading") {
    return (
      <div className="mt-auto pt-5" aria-hidden>
        <Skeleton className="h-4 w-3/4" />
        <Skeleton className="mt-2 h-1.5 w-full rounded-full" />
      </div>
    );
  }
  const line = execPracticeLine(practices, tile.id);
  if (!line) return null;
  const pct = line.checked === 0 ? 0 : (line.inPlace / line.checked) * 100;
  return (
    <div className="mt-auto pt-5">
      <p className="text-sm text-fg-muted">
        {/* A pillar nothing checked says so. "0 of 0" reads as a failure, and it is not one. */}
        {line.checked === 0 ? (
          "No practices checked"
        ) : (
          <>
            <span className="font-semibold tabular-nums text-fg">{line.inPlace}</span> of{" "}
            <span className="tabular-nums">{line.checked}</span> practices with no gaps
          </>
        )}
      </p>
      <span className="mt-2 block h-1.5 overflow-hidden rounded-full bg-line" aria-hidden>
        <span className="block h-full rounded-full bg-status-healthy" style={{ width: `${pct}%` }} />
      </span>
    </div>
  );
}

/** A count is a few digits; a savings figure can run to "$1,240,000". Step a long figure down so
 *  it stays inside the narrowest five-across tile instead of spilling over its border. */
function figureSize(value: string): string {
  if (value.length <= 5) return "text-4xl";
  if (value.length <= 7) return "text-3xl";
  return "text-2xl";
}

function PillarTile({ tile, practices }: { tile: ExecPillarTile; practices: ExecPractices }) {
  return (
    <Link
      href={tile.href}
      className={cn(
        "group flex min-h-56 flex-col rounded-2xl border bg-surface p-5 shadow-xs transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
        TILE[tile.tone],
        !tile.deployed && "border-dashed",
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <h3 className="text-base font-semibold text-fg">{tile.label}</h3>
        <span
          aria-hidden
          className="text-fg-faint transition-colors group-hover:text-accent-text"
        >
          →
        </span>
      </div>
      <p className="mt-1 flex items-center gap-1.5 text-sm font-medium text-fg-muted">
        <span className={cn("h-2 w-2 shrink-0 rounded-full", DOT[tile.tone])} aria-hidden />
        {tile.statusLabel}
      </p>
      {tile.figure ? (
        <div className="mt-5">
          <p
            className={cn(
              "font-bold leading-none tracking-tight tabular-nums",
              figureSize(tile.figure.value),
              FIGURE[tile.figureTone],
            )}
          >
            {tile.figure.value}
            {tile.figure.unit ? (
              <span className="text-xl font-semibold">{tile.figure.unit}</span>
            ) : null}
          </p>
          <p className="mt-1.5 text-sm text-fg-muted">{tile.figure.label}</p>
        </div>
      ) : (
        <p className="mt-5 text-sm leading-relaxed text-fg-muted">{tile.detail}</p>
      )}
      <PracticeLine tile={tile} practices={practices} />
    </Link>
  );
}

function Actions({ overview }: { overview: OverviewBrief }) {
  const actions = buildBriefActions(overview.priorities);
  const report = (
    <Link
      href={`/reports/${overview.input.weekStart}`}
      className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-accent px-3.5 py-2 text-sm font-semibold text-accent-fg transition-colors hover:bg-accent/90"
    >
      Weekly Report
      <span aria-hidden>→</span>
    </Link>
  );
  if (actions.length === 0) {
    return <div className="flex justify-end">{report}</div>;
  }
  return (
    <section>
      <div className="flex items-center justify-between gap-4">
        <h2 className="text-base font-semibold text-fg">This week&apos;s priorities</h2>
        {report}
      </div>
      <ol className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-3">
        {actions.map((a) => (
          <li key={a.rank}>
            <Link
              href={a.href}
              className="group flex h-full gap-3 rounded-2xl border border-line bg-surface p-4 shadow-xs transition-colors hover:border-accent/40"
            >
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-accent/15 text-sm font-bold text-accent-text">
                {a.rank}
              </span>
              <span className="min-w-0 pt-0.5 text-sm font-semibold leading-snug text-fg group-hover:underline">
                {a.title}
              </span>
            </Link>
          </li>
        ))}
      </ol>
    </section>
  );
}

/**
 * The Overview for a reader who wants posture, not agents: the week's verdict with the account's
 * critical, high and practices totals, one tile per pillar, and the week's top actions. The
 * Technical mode keeps the full brief, the Best Practices card and the agent-level pillar grid.
 */
export function ExecutiveOverview({
  cards,
  overview,
  fallbackVerdict,
  practices,
}: ExecutiveOverviewProps) {
  const tiles = buildExecTiles(cards);
  return (
    <div className="space-y-6">
      <Headline
        overview={overview}
        fallbackVerdict={fallbackVerdict}
        totals={execTotals(cards)}
        practices={practices}
      />
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 min-[87.5rem]:grid-cols-5">
        {tiles.map((t) => (
          <PillarTile key={t.id} tile={t} practices={practices} />
        ))}
      </div>
      <Actions overview={overview} />
    </div>
  );
}
