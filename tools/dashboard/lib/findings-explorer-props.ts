// SPDX-License-Identifier: Apache-2.0
// The four props both explorer surfaces derive from their complete finding set. Pure, no I/O.
//
// One function rather than a copy per page: three hand-copied run loaders drifted before
// sub-project 1 unified them, and this is the same shape of duplication.

import {
  agentsPresent,
  regionsPresent,
  severitiesPresent,
  type AggregatedFinding,
  type AgentOption,
} from "@/lib/all-findings";
import { buildHistogram, type FilterHistogram } from "@/lib/findings-histogram";
import { isSuppressionPending } from "@/lib/findings";
import { sliceFindings, FINDINGS_PAGE_CAP, type SlimFinding } from "@/lib/findings-slice";
import type { Severity } from "@/lib/schema/findings";

export interface ExplorerFacets {
  agents: AgentOption[];
  regions: string[];
  severities: Severity[];
}

export interface ExplorerProps {
  /** Capped. The ONLY thing here that does not describe the complete set. */
  rows: SlimFinding[];
  /**
   * How many findings in the COMPLETE set have a pending suppression change. `suppression_pending`
   * is not a histogram dimension, so this can't be read off `histogram` the way every other count
   * is; it has to be counted here, over `complete`, instead of over the capped `rows` the way the
   * component used to do it. Counting off the capped rows undercounts once the set exceeds the
   * page cap, and can miss every pending suppression entirely if they all sort past it.
   *
   * Took the place of a `total: number` field that had gone dead (nothing read it; the honest
   * complete total is already recomputed from `histogram` inside `truncationNotice`), rather than
   * sitting beside it, so the prop list doesn't grow for a value nothing needs.
   */
  pendingCount: number;
  facets: ExplorerFacets;
  histogram: FilterHistogram;
}

/**
 * `complete` must be the FULL post-overlay set, not a page of it. Everything except `rows` is
 * derived from all of it, which is what keeps the dropdowns and every count honest while the
 * list is bounded. Passing an already-sliced list here is the one mistake that silently
 * reintroduces the bug this branch exists to fix.
 */
export function buildExplorerProps(complete: AggregatedFinding[]): ExplorerProps {
  return {
    rows: sliceFindings(complete, 0, FINDINGS_PAGE_CAP),
    pendingCount: complete.filter(isSuppressionPending).length,
    facets: {
      agents: agentsPresent(complete),
      regions: regionsPresent(complete),
      severities: severitiesPresent(complete),
    },
    histogram: buildHistogram(complete),
  };
}
