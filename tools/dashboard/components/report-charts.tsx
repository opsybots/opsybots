// SPDX-License-Identifier: Apache-2.0
import { Card, CardHeader, CardTitle, CardBody } from "@/components/ui/card";
import { formatUsdMonthly } from "@/lib/format";
import { sharesSummingTo100, trendEndpoints } from "@/lib/report-trends";
import type { TrendCharts, PosturePoint, SavingsPoint, ConcentrationRow } from "@/lib/report-trends";

const W = 300;
const H = 56;

function xAt(i: number, n: number): number {
  return n <= 1 ? 0 : (i / (n - 1)) * W;
}

/** Filled band between two y-arrays (top over base), left to right then back. */
function bandPath(topYs: number[], baseYs: number[]): string {
  const n = topYs.length;
  if (n === 0) return "";
  let d = `M ${xAt(0, n)} ${baseYs[0]}`;
  for (let i = 0; i < n; i++) d += ` L ${xAt(i, n)} ${topYs[i]}`;
  for (let i = n - 1; i >= 0; i--) d += ` L ${xAt(i, n)} ${baseYs[i]}`;
  return d + " Z";
}

function PostureTrend({ series }: { series: PosturePoint[] }) {
  const n = series.length;
  const max = Math.max(1, ...series.map((s) => s.highs + s.criticals));
  const yHigh = series.map((s) => H - (s.highs / max) * H);
  const yTotal = series.map((s) => H - ((s.highs + s.criticals) / max) * H);
  const baseline = series.map(() => H);
  return (
    <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="h-14 w-full" role="img" aria-label="Posture over the last 30 days">
      <path d={bandPath(yHigh, baseline)} className="fill-sev-high" opacity={0.55} />
      <path d={bandPath(yTotal, yHigh)} className="fill-sev-critical" opacity={0.85} />
      {series.map((s, i) => (
        <rect key={s.date} x={xAt(i, n) - W / n / 2} y={0} width={W / n} height={H} fill="transparent">
          <title>{`${s.date}: ${s.criticals} critical, ${s.highs} high`}</title>
        </rect>
      ))}
    </svg>
  );
}

function SavingsTrend({ series }: { series: SavingsPoint[] }) {
  if (series.length === 0) {
    return <p className="flex h-14 items-center text-xs text-fg-faint">No savings recorded</p>;
  }
  const n = series.length;
  const max = Math.max(1, ...series.map((s) => s.usd));
  const y = series.map((s) => H - (s.usd / max) * H);
  const baseline = series.map(() => H);
  // A single point has no direction to draw a line in (`M x y` alone paints nothing), and
  // with preserveAspectRatio="none" a <circle> would render as a clipped ellipse rather than
  // a dot. Draw a full-width flat band + line instead, which reads as "held steady".
  const line = n === 1 ? `M 0 ${y[0]} L ${W} ${y[0]}` : series.map((s, i) => `${i === 0 ? "M" : "L"} ${xAt(i, n)} ${y[i]}`).join(" ");
  const area = n === 1 ? `M 0 ${H} L 0 ${y[0]} L ${W} ${y[0]} L ${W} ${H} Z` : bandPath(y, baseline);
  return (
    <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="h-14 w-full" role="img" aria-label="Identified savings over the last 30 days">
      <path d={area} className="fill-accent" opacity={0.25} />
      <path d={line} fill="none" className="stroke-accent" strokeWidth={2} vectorEffect="non-scaling-stroke" />
      {n === 1 ? (
        <rect x={0} y={0} width={W} height={H} fill="transparent">
          <title>{`${series[0]!.date}: ${formatUsdMonthly(series[0]!.usd)}`}</title>
        </rect>
      ) : (
        series.map((s, i) => (
          <rect key={s.date} x={xAt(i, n) - W / n / 2} y={0} width={W / n} height={H} fill="transparent">
            <title>{`${s.date}: ${formatUsdMonthly(s.usd)}`}</title>
          </rect>
        ))
      )}
    </svg>
  );
}

function PillarConcentration({ rows }: { rows: ConcentrationRow[] }) {
  // The printed percentages add up to exactly 100 (#790): rounding each share on its own could
  // print 99 or 101. Weighted by the integer totals the shares come from; the bars keep sharePct.
  const shown = sharesSummingTo100(rows.map((r) => r.total));
  return (
    <div className="flex flex-col gap-2">
      {rows.map((r, i) => (
        <div key={r.pillarId} className="flex items-center gap-3" title={`~${Math.round(r.avgPerDay)}/day`}>
          <span className="w-20 shrink-0 truncate text-xs font-medium text-fg">{r.label}</span>
          <div className="h-2.5 flex-1 overflow-hidden rounded-full bg-line">
            <div className="flex h-full overflow-hidden rounded-full" style={{ width: `${r.sharePct}%` }}>
              {r.crit > 0 && (
                <div className="bg-sev-critical" style={{ width: `${(r.crit / r.total) * 100}%` }} title={`${r.crit} critical`} />
              )}
              {r.high > 0 && (
                <div className="bg-sev-high" style={{ width: `${(r.high / r.total) * 100}%` }} title={`${r.high} high`} />
              )}
            </div>
          </div>
          <span className="w-10 shrink-0 text-right text-[0.6875rem] tabular-nums text-fg-muted">{shown[i]}%</span>
        </div>
      ))}
    </div>
  );
}

function ChartBlock({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="space-y-2">
      <p className="text-[0.65625rem] font-bold uppercase tracking-wider text-fg-faint">{title}</p>
      {subtitle ? <p className="-mt-1 text-[0.6875rem] text-fg-faint">{subtitle}</p> : null}
      {children}
    </div>
  );
}

/**
 * The two numbers the sparkline above cannot be read for.
 *
 * The charts had no axis, no values and no scale, so no figure could be read off them, on the page
 * whose credibility rests on precision. `format` keeps the dollar sign on the savings chart and
 * off the posture one.
 */
function EndpointLabel({
  ends,
  format = (n: number) => `${n}`,
}: {
  ends: { first: number; last: number } | null;
  format?: (n: number) => string;
}) {
  if (!ends) return null;
  return (
    <p className="text-[0.6875rem] tabular-nums text-fg-muted">
      {format(ends.first)} to {format(ends.last)}
    </p>
  );
}

function Placeholder({ text = "Trends appear after a few days of reports" }: { text?: string }) {
  return <p className="flex h-14 items-center text-xs text-fg-faint">{text}</p>;
}

export function ReportTrends({ charts }: { charts: TrendCharts }) {
  const { hasEnoughForTrend, posture, savings, concentration, hasConcentration } = charts;
  if (!hasEnoughForTrend && !hasConcentration) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>Trends</CardTitle>
        <span className="text-xs text-fg-muted">last 30 days</span>
      </CardHeader>
      <CardBody className="grid grid-cols-1 gap-6 md:grid-cols-3">
        <ChartBlock title="Posture">
          {hasEnoughForTrend ? (
            <>
              <PostureTrend series={posture} />
              <EndpointLabel ends={trendEndpoints(posture, (p) => p.criticals + p.highs)} />
            </>
          ) : (
            <Placeholder />
          )}
        </ChartBlock>
        <ChartBlock title="Identified savings">
          {hasEnoughForTrend ? (
            <>
              <SavingsTrend series={savings} />
              <EndpointLabel
                ends={trendEndpoints(savings, (p) => p.usd)}
                format={formatUsdMonthly}
              />
            </>
          ) : (
            <Placeholder />
          )}
        </ChartBlock>
        {/* What the percentages are a share of. Each pillar's crit+high over the fleet's crit+high
            summed across the window (lib/report-trends.ts). Unlabelled it could as easily have
            read as a share of that pillar's own findings, or of the catalog. */}
        <ChartBlock title="Risk by pillar" subtitle="share of critical and high findings">
          {hasConcentration ? <PillarConcentration rows={concentration} /> : <Placeholder text="No risk recorded yet" />}
        </ChartBlock>
      </CardBody>
    </Card>
  );
}
