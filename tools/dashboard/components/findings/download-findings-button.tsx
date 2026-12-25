// SPDX-License-Identifier: Apache-2.0
"use client";

import type { FindingFilters } from "@/lib/all-findings";
import { FINDING_IDS_PARAM } from "@/lib/brief-actions";
import { findingFilterParams } from "@/lib/findings-filter-url";
import { appPath } from "@/lib/front-door";

/**
 * Downloads the COMPLETE filtered set from the server rather than serializing the rows the client
 * happens to hold, which the page cap makes a fraction of the whole.
 */
export function DownloadFindingsButton({
  filters,
  agentId,
  practiceId,
  findingIds,
  disabled = false,
}: {
  filters: FindingFilters;
  agentId?: string;
  /** The practice, if any, the current page is already scoped to. See FindingsExplorer. */
  practiceId?: string;
  findingIds?: string[];
  disabled?: boolean;
}) {
  // The FILTERS go through the shared serializer (lib/findings-filter-url.ts), which the
  // explorer's URL mirror and the export route both also speak, so the page's address bar and
  // this button's href cannot describe different sets. The three below are SCOPE, not filters:
  // they say which set the page is over, which no control here changes.
  const q = findingFilterParams(filters);
  if (agentId) q.set("agentScope", agentId);
  if (practiceId) q.set("practice", practiceId);
  // The route re-derives the complete set from S3, so a scope this button omits means the CSV is
  // account-wide while the page it was clicked on is filtered.
  if (findingIds?.length) q.set(FINDING_IDS_PARAM, findingIds.join(","));
  // Not q.size: URLSearchParams.size is a recent addition whose lib typing is inconsistent
  // across TS DOM libs, so toString() keeps this compiling under strict.
  const qs = q.toString();
  const href = appPath(`/api/findings/export${qs ? `?${qs}` : ""}`);

  if (disabled) {
    return (
      <span className="inline-flex h-8 cursor-not-allowed items-center rounded-md border border-line px-3 text-sm font-medium text-fg-faint">
        Download CSV
      </span>
    );
  }
  return (
    <a
      href={href}
      download
      className="inline-flex h-8 items-center rounded-md border border-line px-3 text-sm font-medium text-fg hover:bg-surface-2"
    >
      Download CSV
    </a>
  );
}
