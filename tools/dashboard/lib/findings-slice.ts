// SPDX-License-Identifier: Apache-2.0
// The wire projection for a findings list row. Pure, no I/O; safe to import from client code.
//
// SlimFinding is deliberately a structural SUBSET of AggregatedFinding (same nested resource
// and recommendation shapes rather than flattened fields), so applyFilters, groupBySeverity,
// affectedTotal/affectedLabel/affectedNames and the suppression helpers all operate on it
// unchanged. Flattening would mean a second implementation of each, free to drift.

import type { Severity, ActionType } from "@/lib/schema/findings";
import type { AggregatedFinding } from "@/lib/all-findings";
import { compareFindings, type SortableFinding } from "@/lib/all-findings";
import { AFFECTED_INLINE_MAX, affectedTotal, SAVINGS_BY_ID_KEY } from "@/lib/findings";

/** Rows shipped to the browser on first render of a findings surface. */
export const FINDINGS_PAGE_CAP = 2000;

/** Rows appended per "Load more". */
export const FINDINGS_LOAD_MORE_CHUNK = 2000;

export interface SlimFinding {
  finding_id: string;
  /** Which run this came from, so the detail action can resolve it. */
  runId: string;
  agentId: string;
  agentName: string;
  region: string;
  severity: Severity;
  title: string;
  resource: {
    type: string;
    /** At most AFFECTED_INLINE_MAX ids: exactly what the collapsed summary line names. */
    ids: string[];
    /** How many the scanner FOUND, resolved before the truncation above. */
    total_count: number;
  };
  recommendation: {
    action_type: ActionType;
    estimated_impact_usd_monthly: number | null;
  };
  metadata: Record<string, unknown> | null;
}

/** The metadata without what each resource saves: up to 24 KB, and only the overlay reads it. */
function slimMetadata(metadata: AggregatedFinding["metadata"]): Record<string, unknown> | null {
  if (!metadata) return null;
  const { [SAVINGS_BY_ID_KEY]: _, ...rest } = metadata;
  return rest;
}

/**
 * Project one aggregated finding to its wire row.
 *
 * total_count is resolved from the FULL resource before the ids are truncated. Computing it
 * afterwards would make every capped finding claim it affects 3 resources.
 */
export function projectSlim(f: AggregatedFinding): SlimFinding {
  return {
    finding_id: f.finding_id,
    runId: f.runId,
    agentId: f.agentId,
    agentName: f.agentName,
    region: f.region,
    severity: f.severity,
    title: f.title,
    resource: {
      type: f.resource.type,
      ids: f.resource.ids.slice(0, AFFECTED_INLINE_MAX),
      total_count: affectedTotal(f.resource),
    },
    recommendation: {
      action_type: f.recommendation.action_type,
      estimated_impact_usd_monthly: f.recommendation.estimated_impact_usd_monthly ?? null,
    },
    metadata: slimMetadata(f.metadata),
  };
}

/** A page of the already-sorted complete set, projected to wire rows. */
export function sliceFindings(
  findings: AggregatedFinding[],
  offset: number,
  limit: number,
): SlimFinding[] {
  return findings.slice(offset, offset + limit).map(projectSlim);
}

/**
 * A position in the findings sort order. Not a row reference: it is the tuple the ordering is
 * defined over, so it stays meaningful even if the row it came from is gone by the next request.
 */
export type FindingCursor = SortableFinding;

/** The cursor for the last row a client holds. A slim row already carries all five fields. */
export function cursorOf(f: SlimFinding): FindingCursor {
  return {
    severity: f.severity,
    agentName: f.agentName,
    title: f.title,
    finding_id: f.finding_id,
    region: f.region,
  };
}

/**
 * The next `limit` rows strictly after `cursor` in sort order, or the first page when null.
 *
 * Keyset rather than offset, deliberately. The complete set is re-read on every Load more, so an
 * index into it is meaningless if a run landed or aged out in between: offset paging would repeat
 * rows the user has seen or, worse, silently skip rows they never will. A cursor names a POSITION
 * in a total ordering, so it is safe against rows landing or aging out between pages. It is not
 * safe against a row whose title or severity changed between two pages: that row moves in the
 * order, so it can be missed or seen twice. Requires `findings` to be sorted by
 * compareFindings, which aggregateFindings guarantees.
 */
export function sliceAfter(
  findings: AggregatedFinding[],
  cursor: FindingCursor | null,
  limit: number,
): SlimFinding[] {
  const start = cursor ? findings.findIndex((f) => compareFindings(f, cursor) > 0) : 0;
  if (start < 0) return [];
  return findings.slice(start, start + limit).map(projectSlim);
}
