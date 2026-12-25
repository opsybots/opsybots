// SPDX-License-Identifier: Apache-2.0
import type { ActionType } from "@/lib/schema/findings";

export function formatDateTime(iso: string | Date | undefined | null): string {
  if (!iso) return "—";
  const d = typeof iso === "string" ? new Date(iso) : iso;
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatDate(iso: string | Date | undefined | null): string {
  if (!iso) return "—";
  const d = typeof iso === "string" ? new Date(iso) : iso;
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

/** Format a date-only string (YYYY-MM-DD) without timezone shifting (renders in UTC). */
export function formatDateOnly(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(`${iso}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  });
}

export function formatRelative(iso: string | Date | undefined | null): string {
  return formatRelativeTo(iso, new Date());
}

/** Like formatRelative, but against an explicit reference time (pure, testable). */
export function formatRelativeTo(iso: string | Date | undefined | null, now: Date): string {
  if (!iso) return "—";
  const d = typeof iso === "string" ? new Date(iso) : iso;
  if (Number.isNaN(d.getTime())) return "—";
  const seconds = (now.getTime() - d.getTime()) / 1000;
  const abs = Math.abs(seconds);
  if (abs < 60) return seconds >= 0 ? "just now" : "in <1m";
  if (abs < 3600) {
    const m = Math.round(abs / 60);
    return seconds >= 0 ? `${m}m ago` : `in ${m}m`;
  }
  if (abs < 86400) {
    const h = Math.round(abs / 3600);
    return seconds >= 0 ? `${h}h ago` : `in ${h}h`;
  }
  const days = Math.round(abs / 86400);
  return seconds >= 0 ? `${days}d ago` : `in ${days}d`;
}

export function formatUsdMonthly(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  const sign = value < 0 ? "-" : "";
  const abs = Math.abs(value);
  return `${sign}$${abs.toLocaleString(undefined, { maximumFractionDigits: 0 })}/mo`;
}

/**
 * How a finding's monthly amount reads, on its row and on the open finding, or null when there is
 * nothing to say. Only a negative amount is a saving, and never on an informational finding. The
 * severity is not asked, because a suppressed finding is stored as info. The locale is fixed, so the
 * server and the browser render the same text.
 */
export function impactWording(r: {
  action_type: ActionType;
  estimated_impact_usd_monthly?: number | null;
}): { row: string; open: string; saves: boolean } | null {
  const value = r.estimated_impact_usd_monthly ?? 0;
  const rounded = Math.round(Math.abs(value));
  if (rounded === 0) return null;
  const amount = `$${rounded.toLocaleString("en-US")}`;
  const saves = value < 0 && r.action_type !== "informational";
  return saves
    ? { row: `saves ${amount}/mo`, open: `Saves about ${amount} a month`, saves }
    : { row: `${amount}/mo`, open: `Cost impact: ${amount} a month`, saves };
}

export function formatNumber(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  return n.toLocaleString();
}

export function daysUntil(iso: string | undefined | null): number | null {
  if (!iso) return null;
  const target = new Date(iso);
  if (Number.isNaN(target.getTime())) return null;
  const now = new Date();
  return Math.round((target.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));
}

export function todayIso(): string {
  return new Date().toISOString().slice(0, 10);
}

export function isoNDaysFromNow(days: number): string {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

const CRON_DAYS: Record<string, string> = {
  SUN: "Sun", MON: "Mon", TUE: "Tue", WED: "Wed", THU: "Thu", FRI: "Fri", SAT: "Sat",
};

/** Humanize an EventBridge schedule expression. Falls back to the raw string. */
export function cronToFriendly(expr: string): string {
  const rate = expr.match(/^rate\((.+)\)$/);
  if (rate) return `Every ${rate[1]}`;

  const cron = expr.match(/^cron\((.+)\)$/);
  if (!cron || cron[1] === undefined) return expr;
  const parts = cron[1].trim().split(/\s+/);
  if (parts.length !== 6) return expr;
  const [min, hour, dom, , dow] = parts;
  if (min === undefined || hour === undefined || dow === undefined) return expr;
  const hh = hour.padStart(2, "0");
  const mm = min.padStart(2, "0");
  const time = `${hh}:${mm} UTC`;
  const day = CRON_DAYS[dow.toUpperCase()];
  if (day && (dom === "?" || dom === "*")) return `Weekly · ${day} ${time}`;
  if ((dow === "?" || dow === "*") && (dom === "*" || dom === "?")) return `Daily · ${time}`;
  return expr;
}

/** Seconds -> "Ns" or "Nm Ss". */
export function formatDuration(seconds: number): string {
  const s = Math.round(seconds);
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m ${s % 60}s`;
}

/** Token count -> "29.2k" / "812". */
export function formatTokens(n: number): string {
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return `${n}`;
}
