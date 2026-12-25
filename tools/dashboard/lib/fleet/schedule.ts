// SPDX-License-Identifier: Apache-2.0
// Pure cadence helpers for the connected-account schedule controls. No I/O.
// Presets fire at 13:00 UTC to match the shipped onboarding-template defaults.

export const PRESETS = ["daily", "weekly", "monthly"] as const;
export type SchedulePreset = (typeof PRESETS)[number];

const PRESET_CRON: Record<SchedulePreset, string> = {
  daily: "cron(0 13 ? * * *)",
  weekly: "cron(0 13 ? * MON *)",
  monthly: "cron(0 13 1 * ? *)",
};

/** EventBridge cron for a preset cadence. */
export function cronForPreset(preset: SchedulePreset): string {
  return PRESET_CRON[preset];
}

// Shared cron parsing + shape classification. Time-of-day (minute/hour) is deliberately ignored:
// cadence is a function of the day-of-month and day-of-week fields only.
export interface CronFields {
  minute: string;
  hour: string;
  dayOfMonth: string;
  month: string;
  dayOfWeek: string;
  year: string;
}

const DOW_TOKEN = /^(?:[1-7]|MON|TUE|WED|THU|FRI|SAT|SUN)$/i;
const DOM_NUMBER = /^\d{1,2}$/;

/** Parse a 6-field EventBridge cron, or null for rate(...) / malformed / non-cron input. */
export function parseCron(expr: string | null | undefined): CronFields | null {
  if (!expr) return null;
  const m = expr.match(/^cron\((.+)\)$/);
  if (!m || !m[1]) return null;
  const parts = m[1].trim().split(/\s+/);
  if (parts.length !== 6) return null;
  const [minute, hour, dayOfMonth, month, dayOfWeek, year] = parts as [
    string, string, string, string, string, string,
  ];
  return { minute, hour, dayOfMonth, month, dayOfWeek, year };
}

/** Classify a schedule expression by cron shape, ignoring minute/hour. "custom" for anything
 *  that is not a clean daily / single-weekday-weekly / single-day-of-month-monthly pattern. */
export function cadenceForExpression(expr: string | null | undefined): SchedulePreset | "custom" {
  const c = parseCron(expr);
  if (!c) return "custom";
  const domWild = c.dayOfMonth === "*" || c.dayOfMonth === "?";
  const dowWild = c.dayOfWeek === "*" || c.dayOfWeek === "?";
  if (domWild && dowWild) return "daily";
  if (domWild && DOW_TOKEN.test(c.dayOfWeek)) return "weekly";
  if (dowWild && DOM_NUMBER.test(c.dayOfMonth)) return "monthly";
  return "custom";
}

/** Rebuild a cron for a new cadence, preserving the current minute + hour (and day-of-week /
 *  day-of-month where still relevant). rate(...) or unparseable input falls back to the canonical
 *  13:00 preset, matching the pre-existing behavior for those exotic cases. */
export function retuneCron(currentExpr: string | null | undefined, cadence: SchedulePreset): string {
  const c = parseCron(currentExpr);
  if (!c) return cronForPreset(cadence);
  if (cadence === "daily") return `cron(${c.minute} ${c.hour} ? * * *)`;
  if (cadence === "weekly") {
    const dow = DOW_TOKEN.test(c.dayOfWeek) ? c.dayOfWeek : "MON";
    return `cron(${c.minute} ${c.hour} ? * ${dow} *)`;
  }
  const dom = DOM_NUMBER.test(c.dayOfMonth) ? c.dayOfMonth : "1";
  return `cron(${c.minute} ${c.hour} ${dom} * ? *)`;
}

/** Write allow-list guard: a rule we may mutate must belong to this account's prefix. */
export function isManagedRuleName(name: string, resourcePrefix: string): boolean {
  return name.startsWith(`${resourcePrefix}-`);
}
