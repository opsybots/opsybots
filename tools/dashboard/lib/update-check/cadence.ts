// SPDX-License-Identifier: Apache-2.0
import type { UpdateCheckOutcome } from "./client";

/**
 * WHEN THE UPDATE CHECK RUNS (check-in and updates spec, section 4.3, "Cadence").
 *
 * The jobs pass fires every ten minutes. The check does not run every time: a `job_leases` row
 * used as an expiring marker (the precedent `lib/brief-save-backoff.ts` set) says "not before
 * this", so the cadence needs no migration. This module holds the numbers and the one decision.
 *
 * Pure: no `server-only`, no `next/*`. The jobs bundle reaches it.
 */

/** After a run that read the index. */
export const UPDATE_CHECK_EVERY_MS = 24 * 3_600_000;
/** After a run that could not: try again soon, not tomorrow. */
export const UPDATE_CHECK_RETRY_MS = 3_600_000;
/** Check now (Settings, Updates) runs at most once in this long. */
export const CHECK_NOW_MIN_INTERVAL_MS = 60_000;

/** The marker lease that holds the daily check off until it expires. */
export const UPDATE_CHECK_LEASE_KEY = "update-check:next";
/**
 * The same marker while checks are turned off, when the job only reads the accounts. A key of its own,
 * so turning checks back on is followed by a check on the next pass (or once the last real check is a
 * day old), not up to a day after the last run that sent nothing.
 */
export const UPDATE_CHECK_OFF_LEASE_KEY = "update-check:off";
/** The marker lease that rate-limits Check now. A different key, so a click never delays the daily run. */
export const CHECK_NOW_LEASE_KEY = "update-check:now";

/**
 * How long the next check is held off after `outcome`: an hour when the read did not complete, a day
 * otherwise. An index that arrived but was not accepted (`invalid`) is not a failure here on
 * purpose, because an hour later the same file would be read again.
 */
export function nextUpdateCheckTtl(outcome: UpdateCheckOutcome): number {
  return outcome.index === "failed" ? UPDATE_CHECK_RETRY_MS : UPDATE_CHECK_EVERY_MS;
}
