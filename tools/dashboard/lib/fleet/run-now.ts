// SPDX-License-Identifier: Apache-2.0
// Pure run-now helpers. No I/O — the server action wires these to AWS + the repo.

/** Reject a manual run if the agent produced a run within this window. */
export const RUN_COOLDOWN_MS = 10 * 60_000;

/**
 * Newest run keys to inspect when deriving the cooldown.
 *
 * Only keys written INSIDE the cooldown window can block a run, so this bounds the listing, not
 * the reads: a quiet agent matches none of them and costs zero GETs. Sized above the number of
 * runs a single scheduled fan-out can write at once (one per region), so a burst
 * cannot push the relevant run out of view.
 */
export const RUN_COOLDOWN_KEY_SCAN = 20;

/**
 * The run keys written inside the cooldown window; only these can block a run.
 *
 * Filtering FIRST is what keeps the per-tier cooldown cheap: resolving a run's tier means
 * reading its body, and this reduces that to the runs that could possibly matter. The common
 * case, an agent that has not run in the last ten minutes, matches nothing and reads nothing.
 */
export function recentKeys<T extends { last_modified: Date | undefined }>(
  keys: T[],
  nowMs: number,
  cooldownMs: number,
): T[] {
  const cutoff = nowMs - cooldownMs;
  // A key with no last_modified is treated as old rather than recent: S3 always sets it, and
  // failing OPEN matches how the rest of this path handles missing read data.
  return keys.filter((k) => (k.last_modified?.getTime() ?? 0) >= cutoff);
}

/**
 * When this agent last ran, from the cooldown-window keys.
 *
 * This took a tier and an index-aligned list of resolved modes until #359, because
 * security-scanner ran two schedules and a manual run of one tier must not be blocked by the
 * other's timestamp. No agent is tiered now, so any recent run blocks, which is what every
 * other agent always did.
 */
export function lastRunAt(recent: { last_modified: Date | undefined }[]): number | null {
  return recent[0]?.last_modified?.getTime() ?? null;
}

/** Cooldown remaining (ms); 0 means a run is allowed now. */
export function runCooldownRemainingMs(
  lastRunAtMs: number | null,
  nowMs: number,
  cooldownMs: number,
): number {
  if (lastRunAtMs === null) return 0;
  return Math.max(0, cooldownMs - (nowMs - lastRunAtMs));
}

/** A new run appeared when the latest run key is present and differs from the pre-invoke baseline. */
export function hasNewerRun(baselineKey: string | null, latestKey: string | null): boolean {
  return latestKey !== null && latestKey !== baselineKey;
}
