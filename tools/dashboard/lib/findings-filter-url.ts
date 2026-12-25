// SPDX-License-Identifier: Apache-2.0
// The one place the findings filter parameter names live. Pure leaf.
//
// Three surfaces speak these names: the explorer's URL mirror, the CSV download button, and
// app/api/findings/export/route.ts, which re-derives the complete set server-side. They were
// already agreed by hand; sharing the serializer is what stops them drifting, and it is what makes
// a filtered page URL and the CSV it offers describe the same set by construction.
//
// Deliberately NOT a place to add a filter: FindingFilters has five predicates and
// lib/findings-histogram.ts has five matching dimensions, which is what keeps the summary bar
// exact while the list below it is capped. A sixth here without a sixth there makes the bar count
// findings the list is hiding.
import type { FindingFilters } from "@/lib/all-findings";
import { Severity } from "@/lib/schema/findings";

/** Read filters off a URL. Unrecognized values are dropped, never passed through. */
export function parseFindingFilters(params: URLSearchParams): FindingFilters {
  const rawSeverity = params.get("severity");
  return {
    agent: params.get("agent") ?? undefined,
    region: params.get("region") ?? undefined,
    severity:
      rawSeverity && Severity.safeParse(rawSeverity).success
        ? (rawSeverity as FindingFilters["severity"])
        : undefined,
    focus: params.get("focus") === "actionable" ? "actionable" : undefined,
    // Exactly "1", matching what the export route checks. Serializing "true" would read as false
    // there and silently export a different set than the page shows.
    showSuppressed: params.get("showSuppressed") === "1",
  };
}

/** Serialize filters for a URL. Defaults are OMITTED, so an unfiltered view has a clean address. */
export function findingFilterParams(filters: FindingFilters): URLSearchParams {
  const q = new URLSearchParams();
  if (filters.agent) q.set("agent", filters.agent);
  if (filters.region) q.set("region", filters.region);
  if (filters.severity) q.set("severity", filters.severity);
  if (filters.focus) q.set("focus", filters.focus);
  if (filters.showSuppressed) q.set("showSuppressed", "1");
  return q;
}
