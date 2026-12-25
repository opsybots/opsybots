// SPDX-License-Identifier: Apache-2.0
import type { CheckResult } from "@/lib/schema/findings";

/** The row note an agent with an unverified check carries, on the Overview cards. */
export const UNVERIFIED_NOTE = "Couldn't check everything";

/**
 * True when any run holds a check that could not be verified: it crashed, or an AWS read it needs
 * was refused (both read `error`). A `null` or absent `checks` means the run predates the field,
 * which is unknown and never unverified, so it does not count.
 */
export function hasUnverifiedCheck(
  regionRuns: readonly { checks?: CheckResult[] | null }[],
): boolean {
  return regionRuns.some((run) => (run.checks ?? []).some((c) => c.status === "error"));
}
