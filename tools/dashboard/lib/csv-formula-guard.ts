// SPDX-License-Identifier: Apache-2.0
/**
 * The one CSV formula-injection guard, shared by every CSV this app emits.
 *
 * It exists as its own module because there were two copies and they had already drifted (#482):
 * `lib/findings-csv.ts` guarded the full lead set while `lib/audit/activity-csv.ts` guarded only
 * `= + - @`, so a value beginning with a tab escaped it. Tab is also absent from the RFC 4180
 * quoting class, so such a cell was written raw.
 *
 * Pure, no imports, no `server-only`: both callers are pure serializers that are safe to import
 * from client code, and this must not change that.
 *
 * The lead set is the OWASP one. `= + - @` are the characters a spreadsheet evaluates directly.
 * Tab, CR and LF are here because Excel strips leading whitespace and control characters before
 * deciding whether a cell is a formula, so `\t=cmd` evaluates exactly as `=cmd` does while
 * matching neither a naive formula check nor the quoting class.
 *
 * A formula can also start inside a value. Where the list separator is a semicolon, as in much of Europe,
 * a spreadsheet opening this comma file splits it on semicolons, and a quote only counts at the start of
 * a cell, so quoting the value does not hold it together. The same goes for a tab or a line break. So a
 * formula character that follows one of those, with or without quotes and spaces between, is guarded too.
 */

const FORMULA_LEAD = /^[=+\-@\t\r\n]/;
/** Always matches a whole run of separators, so a long one is read once and not again from each character. */
const INNER_CELL = /([;\t\r\n][\s"]*)([=+\-@]?)/g;

/**
 * Neutralise a cell a spreadsheet might evaluate, by prefixing a single quote so it is read as
 * text. Apply to TEXT cells before RFC 4180 quoting; a controlled numeric column should be exempt,
 * because guarding it would corrupt a legitimate negative value.
 */
export function guardFormula(value: string): string {
  const inner = value.replace(INNER_CELL, (all, before: string, lead: string) => (lead ? `${before}'${lead}` : all));
  return FORMULA_LEAD.test(value) ? `'${inner}` : inner;
}
