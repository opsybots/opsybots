// SPDX-License-Identifier: Apache-2.0
// Pure CSV serialization for the cross-agent findings view. No I/O. RFC 4180 quoting, CRLF rows,
// no BOM (the BOM is added at the download layer so this function stays pure and testable).

import type { AggregatedFinding } from "@/lib/all-findings";
import { isSuppressed, isPartiallySuppressed, isSuppressionPending } from "@/lib/findings";
// Shared with lib/audit/activity-csv.ts so the two guards cannot drift (#482). The numeric
// impact column below stays deliberately exempt: it is a controlled number, and guarding it
// would corrupt a legitimate negative value.
import { guardFormula } from "@/lib/csv-formula-guard";

const HEADERS = [
  "Severity",
  "Agent",
  "Region",
  "Title",
  "Description",
  "Resource type",
  "Resource IDs",
  "Recommendation",
  "Est. monthly impact (USD)",
  "Confidence",
  "Action type",
  "Tags",
  "Status",
  "Finding ID",
] as const;

/** RFC 4180: wrap in quotes when the value has a comma, quote, CR, or LF; double internal quotes. */
function escapeCell(value: string): string {
  return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

/** Effective suppression status for the Status column. */
function statusOf(f: AggregatedFinding): string {
  const base = isSuppressed(f)
    ? "Suppressed"
    : isPartiallySuppressed(f)
      ? "Partially suppressed"
      : "Active";
  return isSuppressionPending(f) ? `${base} (pending)` : base;
}

/** Serialize aggregated findings to CSV text (header + one row each). Pure. */
export function findingsToCsv(findings: AggregatedFinding[]): string {
  const rows: string[] = [HEADERS.map((h) => escapeCell(h)).join(",")];
  for (const f of findings) {
    const impact = f.recommendation.estimated_impact_usd_monthly;
    const cells: string[] = [
      guardFormula(f.severity),
      guardFormula(f.agentName),
      guardFormula(f.region),
      guardFormula(f.title),
      guardFormula(f.description),
      guardFormula(f.resource.type),
      guardFormula(f.resource.ids.join("; ")),
      guardFormula(f.recommendation.summary),
      impact == null ? "" : String(impact), // numeric; no formula guard (see guardFormula)
      guardFormula(f.recommendation.confidence),
      guardFormula(f.recommendation.action_type),
      guardFormula(f.tags.join("; ")),
      guardFormula(statusOf(f)),
      guardFormula(f.finding_id),
    ];
    rows.push(cells.map((c) => escapeCell(c)).join(","));
  }
  return rows.join("\r\n");
}
