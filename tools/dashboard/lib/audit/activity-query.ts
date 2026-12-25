// SPDX-License-Identifier: Apache-2.0
import type { AuditOutcome } from "./actions";
import type { ActivityCategory } from "./activity-view";

const OUTCOMES: AuditOutcome[] = ["success", "denied", "failed"];
const CATEGORIES: ActivityCategory[] = ["access", "posture"];

export function isOutcome(v: string | undefined): v is AuditOutcome {
  return v != null && (OUTCOMES as string[]).includes(v);
}

export function isCategory(v: string | undefined): v is ActivityCategory {
  return v != null && (CATEGORIES as string[]).includes(v);
}

/** Next 16 delivers `string | string[]` for a repeated query param, so a declared `string` shape
 *  on a page's or route's searchParams is optimistic. Take the first value rather than trusting
 *  the annotation.
 *
 *  Shared by the tenant Activity page (app/(app)/settings/activity/page.tsx) and its CSV export
 *  (app/api/activity/export/route.ts), so the two parse `?outcome=&category=&actor=` identically.
 *  The export route reads the SAME filters the page's own query string carries so "Export CSV"
 *  exports what the admin is currently looking at, not an unfiltered dump. */
export function one(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}
