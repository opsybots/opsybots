// SPDX-License-Identifier: Apache-2.0
/** How long an activity-log row is kept, in days. pruneAuditEvents deletes older rows. */
export const AUDIT_RETENTION_DAYS = 365;

/** Rows removed per sweep pass. audit_events accumulates for a full year before any row becomes
 *  eligible, so the first prune past that anniversary would otherwise face one very large delete
 *  in a pass whose short jobs after the probe phase are budgeted inside PROBE_PHASE_CEILING_MS
 *  (30 s, lib/onboarding/sweep.ts). The sweep runs every 10 minutes, so a backlog drains on its
 *  own. */
export const AUDIT_PRUNE_CAP = 5000;
