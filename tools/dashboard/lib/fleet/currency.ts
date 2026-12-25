// SPDX-License-Identifier: Apache-2.0
// Whether an agent's newest run still says anything about the account today (#788).
//
// Pure, with no I/O and no server-only import, because the Fleet page's agent cards render
// inside a client component and read it too. Fleet's health row (./health.ts) and the healthy
// treatment on the Overview's pillar cards and the Fleet agent cards all decide staleness here, so
// the two pages cannot disagree about the same agent: Fleet calling it "stale" while the Overview
// painted it healthy is exactly the defect this module exists to prevent.
import type { ScheduleRule } from "@/lib/aws/eventbridge";
import { cadenceForExpression } from "@/lib/fleet/schedule";
import { formatRelativeTo } from "@/lib/format";

const DAY = 86_400_000;
/** Stale = older than this many times the agent's shortest enabled schedule interval. */
export const STALE_FACTOR = 2;

/** One schedule rule as Fleet shows it. Lives here so `shortestEnabledIntervalMs` can take it. */
export interface AgentRuleView {
  name: string;
  scheduleExpression: string | null;
  enabled: boolean;
}

/** Milliseconds between runs for a schedule expression, or null if empty/unknown. */
export function cadenceIntervalMs(expr: string | null | undefined): number | null {
  if (!expr) return null;
  const rate = expr.match(/^rate\((\d+)\s+(minute|minutes|hour|hours|day|days)\)$/);
  if (rate) {
    const n = Number(rate[1]);
    const unit = rate[2] ?? "";
    const per = unit.startsWith("minute") ? 60_000 : unit.startsWith("hour") ? 3_600_000 : DAY;
    return n * per;
  }
  const cadence = cadenceForExpression(expr);
  if (cadence === "daily") return DAY;
  if (cadence === "weekly") return 7 * DAY;
  if (cadence === "monthly") return 30 * DAY;
  return 7 * DAY; // custom cron: conservative weekly fallback
}

/** Shortest interval among the ENABLED schedules, or null if none is enabled. */
export function shortestEnabledIntervalMs(rules: AgentRuleView[]): number | null {
  const intervals = rules
    .filter((r) => r.enabled)
    .map((r) => cadenceIntervalMs(r.scheduleExpression))
    .filter((x): x is number => x !== null);
  return intervals.length ? Math.min(...intervals) : null;
}

/** An agent with schedules, none of them enabled. No schedule at all is not "paused". */
export function isPaused(schedules: Pick<ScheduleRule, "state">[]): boolean {
  return schedules.length > 0 && !schedules.some((r) => r.state === "ENABLED");
}

/** Whether a run this old is past STALE_FACTOR times the interval. No age or no cadence: not stale. */
export function isStale(lastRunAgeMs: number | null, intervalMs: number | null): boolean {
  return lastRunAgeMs !== null && intervalMs !== null && lastRunAgeMs > STALE_FACTOR * intervalMs;
}

/** Why an agent's newest run is not evidence about the account now. */
export type CurrencyGap = "not_deployed" | "paused" | "stale";

export interface CurrencyInput {
  lambda: { exists: boolean };
  schedules: ScheduleRule[];
  /** Start of the agent's newest run (AgentAggregate.lastRunAt), or null when it has none. */
  lastRunAt: string | null;
}

/**
 * The gap, or null when the agent is current. Precedence matches Fleet's `operationalStatus`
 * (not deployed, then paused, then stale), which the tests pin against `buildAgentHealth`.
 *
 * Null for an agent with no run: the run status already says "never run", and that is a
 * different claim from "ran, but too long ago". Null too when no enabled schedule has a cadence
 * to be late against, which is Fleet's answer for the same agent.
 */
export function currencyGap(a: CurrencyInput, nowMs: number): CurrencyGap | null {
  if (!a.lambda.exists) return "not_deployed";
  if (isPaused(a.schedules)) return "paused";
  const started = a.lastRunAt ? new Date(a.lastRunAt).getTime() : Number.NaN;
  const ageMs = Number.isFinite(started) ? Math.max(0, nowMs - started) : null;
  const intervalMs = shortestEnabledIntervalMs(
    a.schedules.map((r) => ({
      name: r.name,
      scheduleExpression: r.schedule_expression ?? null,
      enabled: r.state === "ENABLED",
    })),
  );
  return isStale(ageMs, intervalMs) ? "stale" : null;
}

/** The note a card shows for a gap, in the words Fleet's status column uses. */
export function currencyNote(gap: CurrencyGap, lastRunAt: string | null, now: Date): string {
  if (gap === "not_deployed") return "Not deployed";
  if (gap === "paused") return "Paused";
  return `Stale, last run ${formatRelativeTo(lastRunAt, now)}`;
}
