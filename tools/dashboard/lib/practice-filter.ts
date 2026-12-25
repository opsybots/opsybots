// SPDX-License-Identifier: Apache-2.0
// The three views of the best-practice catalog. Pure leaf.
//
// One module owns the segment list, the URL values and the predicate, because a control that
// names a set and a page that scopes to a different one is exactly how a filter comes to lie.
import type { PracticeRow, PracticeStatus } from "@/lib/practices";

export type PracticeView = "all" | "attention" | "in-place";

/**
 * Segment order, left to right. All is FIRST and is the default, deliberately: the user should
 * see what they are doing right, not only the failures, and defaulting to the gap list would
 * undercut the assurance framing (spec 2026-09-08-dashboard-ux-refresh-design.md section 2).
 *
 * All's href is the bare path, so the default view carries no query string.
 */
export const PRACTICE_VIEWS: { id: PracticeView; label: string; href: string }[] = [
  { id: "all", label: "All", href: "/practices" },
  // The VALUE stays "gaps" even though the label is "Needs attention": the Overview's Best
  // Practices card links /practices?only=gaps for its unverified line, and bookmarks exist.
  { id: "attention", label: "Needs attention", href: "/practices?only=gaps" },
  { id: "in-place", label: "No gaps found", href: "/practices?only=in-place" },
];

const STATUSES: Record<PracticeView, PracticeStatus[] | null> = {
  all: null,
  attention: ["gap", "not_verified"],
  // in_place LITERALLY. Not "everything that does not need attention": an `accepted` practice is
  // not in place, and a `not_checked` one is a practice nothing reported on, so either under this
  // heading would be a false claim of health. Both stay reachable from All.
  "in-place": ["in_place"],
};

/** Read the view off `?only=`. An unrecognized value falls back to All rather than to nothing. */
export function parsePracticeView(only: string | undefined): PracticeView {
  if (only === "gaps") return "attention";
  if (only === "in-place") return "in-place";
  return "all";
}

export function filterPracticeRows(rows: PracticeRow[], view: PracticeView): PracticeRow[] {
  const allowed = STATUSES[view];
  return allowed === null ? rows : rows.filter((r) => allowed.includes(r.status));
}
