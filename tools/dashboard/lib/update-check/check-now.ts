// SPDX-License-Identifier: Apache-2.0
import type { CHECKS_OFF } from "@/lib/updates/copy";
import type { UpdateCheckOutcome } from "./client";

/**
 * CHECK NOW'S ONCE-A-MINUTE LIMIT (check-in and updates spec, section 4.3, "Check
 * now"). One decision: claim the Check now marker, and only the caller that claimed it runs the
 * check. The claim and the run are injected, so the rule is tested against a real lease and the
 * live wiring (`check-now-live.ts`) is the only place that names the database.
 *
 * A click on Settings, Updates that arrives inside the minute, or at the same moment as another, is
 * refused with `CHECKED_RECENTLY` and runs nothing, so a held-down button or two admins cannot make
 * the install download the index more than once a minute.
 *
 * Pure: no `server-only`, no `next/*`. It imports types only.
 */

export const CHECKED_RECENTLY = "Checked less than a minute ago. Try again in a minute.";
/** The database was unavailable (the claim or the run rejected), so nothing is known about the check. */
export const COULDNT_CHECK = "Couldn't check right now. Try again in a minute.";

export type CheckNowResult =
  | { ok: true; outcome: UpdateCheckOutcome }
  | { ok: false; message: typeof CHECKED_RECENTLY | typeof COULDNT_CHECK | typeof CHECKS_OFF };

export interface CheckNowDeps {
  /** Take the Check now marker for a minute. True when this caller took it, false when a holder has it. */
  claim(): Promise<boolean>;
  /** Run the check once, with the account refresh. Resolves even when they fail; rejects only when the database is unavailable. */
  run(): Promise<UpdateCheckOutcome>;
  /** Told of a rejection from `claim` or `run`, which `checkNow` itself turns into `COULDNT_CHECK`. */
  onError?(err: unknown): void;
}

/** Never rejects: a click always gets an answer to show. */
export async function checkNow(deps: CheckNowDeps): Promise<CheckNowResult> {
  try {
    if (!(await deps.claim())) return { ok: false, message: CHECKED_RECENTLY };
    return { ok: true, outcome: await deps.run() };
  } catch (err) {
    deps.onError?.(err);
    return { ok: false, message: COULDNT_CHECK };
  }
}
