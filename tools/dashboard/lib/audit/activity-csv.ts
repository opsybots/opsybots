// SPDX-License-Identifier: Apache-2.0
// Pure CSV serialization for a tenant's activity export. No I/O, no `server-only`; safe to import
// from a unit test directly. No source_ip column by default: a tenant-scoped CSV is built from
// rows already run through buildActivityView with `scope: "tenant"`, which strips it, and without
// `includeSourceIp` this file writes no IP even if a caller passed operator-scoped rows by
// mistake. The column exists only when a caller opts in explicitly, which the activity export does
// (customer-edition spec 4.9).

import { guardFormula } from "@/lib/csv-formula-guard";
import type { ActivityRow } from "./activity-view";

function cell(value: string | null): string {
  const raw = value ?? "";
  // Shared with findings-csv so the two cannot drift again (#482). This file used to keep its own
  // narrower copy, /^[=+\-@]/, which a tab-led payload escaped; tab is not in the quoting class
  // below either, so such a cell was written raw. Audit fields carry attacker-influenced text (an
  // added member's email address, a connection name) and this file's output is handed to an external
  // compliance reviewer who opens it in Excel.
  const safe = guardFormula(raw);
  // A bare \r (not just \n) must trigger quoting too: Excel and several CSV parsers treat a lone
  // carriage return as a record terminator on its own, so an unquoted one would silently split one
  // logical row into two and the file would stop being rectangular. targetLabel/actorEmail are
  // user-supplied and only length-capped at the repo layer (AUDIT_TARGET_MAX), so a bare CR is
  // reachable through an API-submitted connection or workspace name even though no UI control here
  // would produce one.
  return /[",\r\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

export interface ActivityCsvOptions {
  /**
   * True when more matching rows exist beyond the ones in `rows`. The caller (the export route)
   * fetches one more row than its cap to detect this, then trims back to the cap before calling
   * here, so `rows.length` at that point IS the count actually being shown.
   *
   * This file's stated purpose is evidence a customer admin hands an auditor. A CSV that silently contains a subset of the matching rows is worse than one that
   * errors: it looks complete, so nobody checks. That is the same "looks complete, isn't" failure
   * mode as filtering after the database has already applied LIMIT (see the export route's own
   * doc comment); a silent row cap is the same defect relocated from the filter to the count.
   */
  truncated?: boolean;
  /**
   * Append a sixth `source_ip` column, beside an operator-scoped view. Without it the file keeps
   * exactly five columns.
   */
  includeSourceIp?: boolean;
}

/**
 * Sentinel value in the timestamp column of the trailing truncation-notice row (see below). Not a
 * valid ISO-8601 instant, so a reader sorting or filtering that column by date sees this row stand
 * out immediately, and code parsing the column (`Date.parse(row[0])` failing, or a strict ISO regex
 * not matching) will not mistake it for a real event.
 */
const TRUNCATION_MARKER = "NOTICE";

/**
 * Text of the trailing notice row appended when the export was capped. Kept plain (no severity or
 * alarm language: this is an export-size limit, not a finding) and actionable (says what to do
 * about it).
 */
function truncationMessage(shown: number): string {
  const noun = shown === 1 ? "row" : "rows";
  return `Export truncated at ${shown} ${noun}. Narrow the filters or the date range and export again to see the rest.`;
}

/**
 * Serialize a tenant's activity rows to CSV text (header + one row each). Pure. Note values are
 * already bounded to 256 chars at the repo layer (AUDIT_TARGET_MAX), so no further truncation is
 * needed for those cells.
 *
 * When `opts.truncated` is set, a final row is appended making that visible IN THE FILE ITSELF,
 * not only in a response header a person opening the download would never see. That row has the
 * SAME shape as every data row (five columns, or six with `includeSourceIp`), deliberately, so a
 * strict CSV consumer that rejects a
 * ragged (inconsistent field count) row does not choke on it; only the unmistakable, non-ISO
 * `NOTICE` marker in the timestamp column and the message text distinguish it from real data. With
 * the message's current wording the rendered row is UNQUOTED, e.g.
 * `NOTICE,,,,Export truncated at 10000 rows. Narrow the filters or the date range and export again
 * to see the rest.`, since the message contains none of the characters `cell()` quotes on; it is
 * still passed through `cell()` (not inlined raw) so a future wording change that adds a comma or
 * quote stays safe automatically.
 */
export function activityToCsv(rows: ActivityRow[], opts: ActivityCsvOptions = {}): string {
  const header = opts.includeSourceIp
    ? "timestamp,actor,action,outcome,target,source_ip"
    : "timestamp,actor,action,outcome,target";
  const lines = rows.map((r) => {
    const cells = [
      r.createdAt.toISOString(),
      cell(r.actorEmail),
      cell(r.action),
      cell(r.outcome),
      cell(r.targetLabel),
    ];
    if (opts.includeSourceIp) cells.push(cell(r.sourceIp));
    return cells.join(",");
  });
  if (opts.truncated) {
    const notice = [TRUNCATION_MARKER, "", "", "", cell(truncationMessage(rows.length))];
    // Same width as the header, so the file stays rectangular with the extra column too.
    if (opts.includeSourceIp) notice.push("");
    lines.push(notice.join(","));
  }
  return [header, ...lines].join("\n");
}
