// SPDX-License-Identifier: Apache-2.0
import { appPath } from "@/lib/front-door";

/**
 * The activity page's links that carry its filters, with this build's basePath (customer-edition C
 * spec 4.6 C). Built here rather than inline in the page so they can be tested without rendering
 * it, and because a path built into a variable is out of the basePath drift test's reach.
 */

/** The CSV export, with the page's outcome, category and actor filters (never `before`). */
export function activityExportHref(filterQuery: string): string {
  return appPath(filterQuery ? `/api/activity/export?${filterQuery}` : "/api/activity/export");
}

/** The next page: the same filters plus the `before` cursor. */
export function activityOlderHref(filterParams: URLSearchParams, before: string): string {
  const p = new URLSearchParams(filterParams);
  p.set("before", before);
  return appPath(`/settings/activity?${p.toString()}`);
}
