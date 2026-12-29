// SPDX-License-Identifier: Apache-2.0
// Pure week-anchor helpers. A "week" is Monday-anchored in UTC: every day Mon..Sun maps to
// that week's Monday. This module is the single source of truth for week boundaries. No I/O.

/** The Monday of `date`'s week, as an ISO "YYYY-MM-DD" date string (UTC). */
export function weekStartOf(date: Date): string {
  const dow = date.getUTCDay(); // 0=Sun, 1=Mon, ... 6=Sat
  const daysSinceMonday = (dow + 6) % 7; // Mon->0, Tue->1, ... Sun->6
  const monday = new Date(
    Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate() - daysSinceMonday),
  );
  return monday.toISOString().slice(0, 10);
}

/** True for a real date that is a Monday, which is what every week key is. */
export function isWeekStart(day: string): boolean {
  const date = new Date(`${day}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && weekStartOf(date) === day;
}

/** A human week label from a week-anchor "YYYY-MM-DD", e.g. "Week of June 15". No em dashes. */
export function weekLabelOf(weekStart: string): string {
  const d = new Date(`${weekStart}T00:00:00Z`);
  return `Week of ${d.toLocaleDateString("en-US", { month: "long", day: "numeric", timeZone: "UTC" })}`;
}
