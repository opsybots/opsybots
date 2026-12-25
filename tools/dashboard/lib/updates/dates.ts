// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";

/**
 * The two date shapes the release index uses. Both refuse a date the calendar does not have:
 * 2026-02-30 matches the pattern, and JavaScript would read it as 2 March.
 *
 * Pure: no `server-only`, no `next/*`. The jobs bundle reaches it.
 */

function isRealDate(s: string): boolean {
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

function isRealInstant(s: string): boolean {
  const d = new Date(s);
  return !Number.isNaN(d.getTime()) && d.toISOString().replace(/\.\d{3}Z$/, "Z") === s;
}

/** "2026-12-24". */
export const CalendarDate = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/)
  .refine(isRealDate, "not a real calendar date");

/** "2026-12-24T10:00:00Z": a whole second, in UTC. */
export const UtcInstant = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/)
  .refine(isRealInstant, "not a real UTC instant");
