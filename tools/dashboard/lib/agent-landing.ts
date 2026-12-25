// SPDX-License-Identifier: Apache-2.0
// Pure helpers for the agent landing page. No I/O.

import { ROLE_RANK, type Role } from "@/lib/auth/roles";
import { cadenceForExpression } from "@/lib/fleet/schedule";
import { cronToFriendly } from "@/lib/format";

/** Show Run-now only for editor/admin on a real, selected account whose manager role is live. */
export function canRunNow(accountId: string | null, role: Role, managerAvailable: boolean): boolean {
  return accountId !== null && managerAvailable && ROLE_RANK[role] >= ROLE_RANK.editor;
}

/** A compact cadence label for the profile card, e.g. "weekly" or "daily · weekly". */
export function cadenceLabel(
  schedules: { schedule_expression?: string | null | undefined }[],
): string {
  if (schedules.length === 0) return "no schedule";
  const labels = schedules.map((s) => {
    const preset = cadenceForExpression(s.schedule_expression);
    return preset === "custom" ? cronToFriendly(s.schedule_expression ?? "") : preset;
  });
  // Deduped: a multi-region agent has one rule per region, almost always on the same cron, and
  // repeating the identical label once per region says nothing. Genuinely differing schedules
  // still all show.
  return [...new Set(labels)].join(" · ");
}
