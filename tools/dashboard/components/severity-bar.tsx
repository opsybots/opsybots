// SPDX-License-Identifier: Apache-2.0
import { SeverityCounts } from "@/lib/schema/findings";
import { cn } from "@/lib/utils";
import { SeverityMarks } from "@/components/severity-marks";

const order = ["critical", "high", "medium", "low", "info"] as const;
const colors: Record<(typeof order)[number], string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
  info: "bg-sev-info",
};
const labels: Record<(typeof order)[number], string> = {
  critical: "C",
  high: "H",
  medium: "M",
  low: "L",
  info: "I",
};
const textColors: Record<(typeof order)[number], string> = {
  critical: "text-sev-critical",
  high: "text-sev-high",
  medium: "text-sev-medium",
  low: "text-sev-low",
  info: "text-sev-info",
};

/**
 * `clear` is REQUIRED on the bar path and not accepted at all off it, which is why this is a union
 * rather than one optional prop. SeverityMarks cannot derive health from counts (see the prop's
 * own comment there), so a bar-variant caller that omitted it would have silently reinstated a
 * counts-only health claim; the default variant renders no band, so the prop would mean nothing.
 */
type SeverityBarProps =
  | {
      counts: SeverityCounts;
      variant: "bar";
      clear: boolean;
      className?: string;
    }
  | {
      counts: SeverityCounts;
      variant?: "default";
      clear?: undefined;
      className?: string;
    };

export function SeverityBar(props: SeverityBarProps) {
  const { counts, className } = props;
  if (props.variant === "bar") {
    return <SeverityMarks counts={counts} clear={props.clear} className={className} />;
  }

  const total = order.reduce((acc, k) => acc + counts[k], 0);
  if (total === 0) {
    return (
      <span className={cn("text-xs text-fg-faint", className)}>no findings</span>
    );
  }
  const bar = (
    <div className="flex h-2 overflow-hidden rounded-full bg-line" style={{ width: "10rem" }}>
      {order.map((k) =>
        counts[k] > 0 ? (
          <div
            key={k}
            className={colors[k]}
            style={{ width: `${(counts[k] / total) * 100}%` }}
            title={`${counts[k]} ${k}`}
          />
        ) : null,
      )}
    </div>
  );
  return (
    <div className={cn("flex items-center gap-2", className)}>
      {bar}
      <div className="flex gap-1.5 font-mono text-xs text-fg-muted">
        {order.map((k) =>
          counts[k] > 0 ? (
            <span key={k} title={k} className="tabular-nums">
              <span className={cn("font-semibold", textColors[k])}>{labels[k]}</span>
              {counts[k]}
            </span>
          ) : null,
        )}
      </div>
    </div>
  );
}

export function SeverityChip({ severity }: { severity: keyof typeof colors }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-sm px-1.5 py-0.5 text-xs font-semibold uppercase tracking-wide ring-1 ring-inset",
        severity === "critical" && "bg-red-50 text-red-800 ring-red-200 dark:bg-red-950 dark:text-red-300 dark:ring-red-900",
        severity === "high" && "bg-orange-50 text-orange-800 ring-orange-200 dark:bg-orange-950 dark:text-orange-300 dark:ring-orange-900",
        severity === "medium" && "bg-amber-50 text-amber-800 ring-amber-200 dark:bg-amber-950 dark:text-amber-300 dark:ring-amber-900",
        severity === "low" && "bg-lime-50 text-lime-800 ring-lime-200 dark:bg-lime-950 dark:text-lime-300 dark:ring-lime-900",
        severity === "info" && "bg-slate-100 text-slate-700 ring-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:ring-slate-700",
      )}
    >
      {severity}
    </span>
  );
}
