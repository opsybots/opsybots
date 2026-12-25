// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { SIGNIN_LOG_RETENTION_DAYS } from "./signin-rate-limit";

const DAY_MS = 24 * 60 * 60 * 1000;

/** Rows one pass may delete, keeping a transaction under DSQL's 3,000-row limit and the pass
 *  bounded. The table holds a trickle, so a backlog drains in a few passes. */
export const SIGNIN_PRUNE_CAP = 5000;

export interface AuthPruneDeps {
  now: Date;
  /** Delete auth_attempts rows created strictly before `cutoff`. Returns rows removed. */
  deleteAttemptsBefore(cutoff: Date): Promise<number>;
}

export interface AuthPruneSummary {
  pruned: number;
  cutoff: string;
  capHit: boolean;
}

/** Delete sign-in attempt rows past the retention window. Errors are NOT caught here; the jobs
 *  pass classifies them (authAttemptsPruneFailure), the same shape as the audit prune. */
export async function pruneAuthAttempts(deps: AuthPruneDeps): Promise<AuthPruneSummary> {
  const cutoff = new Date(deps.now.getTime() - SIGNIN_LOG_RETENTION_DAYS * DAY_MS);
  const pruned = await deps.deleteAttemptsBefore(cutoff);
  return { pruned, cutoff: cutoff.toISOString(), capHit: pruned >= SIGNIN_PRUNE_CAP };
}
