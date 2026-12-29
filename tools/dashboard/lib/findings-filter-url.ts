// SPDX-License-Identifier: Apache-2.0
// The one place the findings filter parameter names live. Pure leaf.
//
// Three surfaces speak these names: the explorer's URL mirror, the CSV download button, and
// app/api/findings/export/route.ts, which re-derives the complete set server-side. They were
// already agreed by hand; sharing the serializer is what stops them drifting, and it is what makes
// a filtered page URL and the CSV it offers describe the same set by construction.
//
// Deliberately NOT a place to add a filter: FindingFilters has six predicates and
// lib/findings-histogram.ts has six matching dimensions, which is what keeps the summary bar
// exact while the list below it is capped. A seventh here without a seventh there makes the bar count
// findings the list is hiding.
import type { FindingFilters } from "@/lib/all-findings";
import { Severity } from "@/lib/schema/findings";

/**
 * Whether informational findings show when the URL does not say. Hidden, except where hiding them
 * would answer a question with nothing: a reader who asked for that severity, or a page (`base`)
 * opened on particular findings or on an agent that reports nothing else.
 */
function infoShownByDefault(severity: FindingFilters["severity"], base: boolean): boolean {
  return base || severity === "info";
}

/** Read filters off a URL. Unrecognized values are dropped, never passed through. */
export function parseFindingFilters(params: URLSearchParams, showInfoByDefault = false): FindingFilters {
  const rawSeverity = params.get("severity");
  const severity =
    rawSeverity && Severity.safeParse(rawSeverity).success
      ? (rawSeverity as FindingFilters["severity"])
      : undefined;
  const rawInfo = params.get("showInfo");
  const showInfo =
    rawInfo === "1" || (rawInfo !== "0" && infoShownByDefault(severity, showInfoByDefault));
  return {
    agent: params.get("agent") ?? undefined,
    region: params.get("region") ?? undefined,
    severity,
    focus: params.get("focus") === "actionable" ? "actionable" : undefined,
    // Exactly "1", matching what the export route checks. Serializing "true" would read as false
    // there and silently export a different set than the page shows.
    showSuppressed: params.get("showSuppressed") === "1",
    hideInfo: !showInfo,
  };
}

/** Serialize filters for a URL. Defaults are OMITTED, so an unfiltered view has a clean address. */
export function findingFilterParams(
  filters: FindingFilters,
  showInfoByDefault = false,
): URLSearchParams {
  const q = new URLSearchParams();
  if (filters.agent) q.set("agent", filters.agent);
  if (filters.region) q.set("region", filters.region);
  if (filters.severity) q.set("severity", filters.severity);
  if (filters.focus) q.set("focus", filters.focus);
  if (filters.showSuppressed) q.set("showSuppressed", "1");
  // Undefined is a caller with no opinion, which leaves the page to its own default.
  if (
    filters.hideInfo !== undefined &&
    filters.hideInfo === infoShownByDefault(filters.severity, showInfoByDefault)
  ) {
    q.set("showInfo", filters.hideInfo ? "0" : "1");
  }
  return q;
}
