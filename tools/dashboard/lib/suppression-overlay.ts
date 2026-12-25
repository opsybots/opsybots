// SPDX-License-Identifier: Apache-2.0
import type { Finding, Severity } from "@/lib/schema/findings";
import type { Suppression } from "@/lib/schema/suppressions";
import { isActiveSuppression } from "@/lib/suppressions";
import { SAVINGS_BY_ID_KEY, suppressionDetails, unlistedCount } from "@/lib/findings";

export interface EffectiveSuppression {
  suppressed: boolean;
  partially_suppressed: boolean;
}

/** The ids the last run took off a partly suppressed finding. */
function takenOff(finding: Finding): string[] {
  return suppressionDetails(finding)?.removed_resource_ids ?? [];
}

/**
 * Every id the finding found and can name: the listed ones, then those the last run took off. One
 * can be there twice, e.g. a security group open on two ports, and then the total counts it twice.
 */
export function foundResourceIds(stored: Finding): string[] {
  return [...stored.resource.ids, ...takenOff(stored)];
}

/**
 * The entries for this finding that are in force: one for the whole of it, and one for some of its
 * resources. Only the first of each counts, never several added up, as in the agents' `apply`.
 */
function entriesInForce(finding: Finding, suppressions: Suppression[], today: string) {
  const matches = suppressions.filter(
    (s) => s.finding_id === finding.finding_id && isActiveSuppression(s, today),
  );
  return {
    whole: matches.find((m) => !m.resource_ids || m.resource_ids.length === 0),
    partial: matches.find((m) => m.resource_ids && m.resource_ids.length > 0),
  };
}

/**
 * Effective suppressed state for one finding vs. a set of suppressions, mirroring the
 * agent-side matching in shared/opsybots_agents/.../suppressions.py `apply`. Severity and resource
 * ids stay as stored until the next run; the $ amount does not (`amountNow`). Match by
 * finding_id; a whole-finding match (no resource_ids, either mode) wins → suppressed. Otherwise a
 * partial match (resource_ids) that leaves NO remaining ids degrades to whole → suppressed; a
 * partial match with remaining ids → partially_suppressed. A finding that found more resources than
 * it lists always has some remaining, so only a whole-finding match suppresses it. Only active
 * (non-expired) entries count.
 */
export function computeEffectiveSuppression(
  finding: Finding,
  suppressions: Suppression[],
  today: string,
): EffectiveSuppression {
  const { whole, partial } = entriesInForce(finding, suppressions, today);
  if (whole) return { suppressed: true, partially_suppressed: false };

  // Nobody has accepted the resources the finding had no room to list, whatever the entry covers.
  if (partial && unlistedCount(finding) > 0) return { suppressed: false, partially_suppressed: true };
  if (partial) {
    const removed = new Set(partial.resource_ids ?? []);
    // The agent matches against every id it found, so count the ones the last run took off too.
    const remaining = foundResourceIds(finding).filter((id) => !removed.has(id));
    if (remaining.length === 0) return { suppressed: true, partially_suppressed: false };
    return { suppressed: false, partially_suppressed: true };
  }

  return { suppressed: false, partially_suppressed: false };
}

/**
 * The resources someone accepted on a finding that is only partly accepted, as of today. Empty when
 * the finding is wholly accepted or not accepted. `suppressions` is null when the file could not be
 * read, and then these are the ones the last run took off.
 */
export function acceptedResources(
  finding: Finding,
  suppressions: Suppression[] | null,
  today: string,
): string[] {
  if (suppressions === null) return takenOff(finding);
  if (!computeEffectiveSuppression(finding, suppressions, today).partially_suppressed) return [];
  return entriesInForce(finding, suppressions, today).partial?.resource_ids ?? [];
}

function metaBool(f: Finding, key: string): boolean {
  return (f.metadata as Record<string, unknown> | null | undefined)?.[key] === true;
}

/** Who suppressed a finding, and what of it, as of today. */
export interface Acceptance {
  state: "all" | "some" | "removed";
  reason: string | null;
  by: string | null;
  on: string | null; // YYYY-MM-DD; the scan does not record it for a partial one
  until: string | null;
  leftOutNextRun: boolean; // mode "drop"
  originalSeverity: Severity | null; // only when the last scan turned the finding to info
  names: string[]; // "some": suppressed resources this finding found, each named once
  notListed: string[]; // "some": suppressed resources it does not list, each named once
}

/**
 * The suppression on one finding, or null when nobody has suppressed it. `stored` is the finding as
 * the run holds it, before `overlaySuppressions`, which overwrites the flags compared with here.
 * The details come from the saved entry in force. `suppressions` is null when the file could not be
 * read, and then they are what the last run recorded.
 */
export function acceptanceOf(
  stored: Finding,
  suppressions: Suppression[] | null,
  today: string,
): Acceptance | null {
  const recorded = suppressionDetails(stored);
  const wasAll = metaBool(stored, "suppressed");
  const wasSome = metaBool(stored, "partially_suppressed");
  const severity = recorded?.original_severity as Severity | undefined;
  const none = {
    reason: null,
    by: null,
    on: null,
    until: null,
    leftOutNextRun: false,
    originalSeverity: wasAll && severity && severity !== "info" ? severity : null,
    names: [],
    notListed: [],
  };

  if (suppressions === null) {
    if (!wasAll && !wasSome) return null;
    return {
      ...none,
      state: wasAll ? "all" : "some",
      reason: recorded?.reason ?? null,
      by: recorded?.added_by ?? null,
      on: recorded?.added_at ?? null,
      until: recorded?.expires_at ?? null,
      names: wasAll ? [] : [...new Set(takenOff(stored))],
    };
  }

  const now = computeEffectiveSuppression(stored, suppressions, today);
  const { whole, partial } = entriesInForce(stored, suppressions, today);
  const entry = now.suppressed ? (whole ?? partial) : now.partially_suppressed ? partial : undefined;
  if (!entry) {
    // Only what the last run had really suppressed can have been removed since.
    const removed = wasAll || (wasSome && takenOff(stored).length > 0);
    return removed ? { ...none, state: "removed" } : null;
  }

  const found = new Set(foundResourceIds(stored));
  const ids = now.suppressed ? [] : [...new Set(entry.resource_ids ?? [])];
  return {
    ...none,
    state: now.suppressed ? "all" : "some",
    reason: entry.reason,
    by: entry.added_by,
    on: entry.added_at,
    until: entry.expires_at ?? null,
    // The run keeps a finding that a "drop" entry covers only some of, whatever its mode says.
    leftOutNextRun: now.suppressed && entry.mode === "drop",
    names: ids.filter((id) => found.has(id)),
    notListed: ids.filter((id) => !found.has(id)),
  };
}

/** To the cent as Python's `round` does it, which sends an exact half cent to the even one. */
function toCents(usd: number): number {
  const eighths = usd * 8;
  const isHalfCent = Number.isInteger(eighths) && eighths % 2 !== 0;
  return isHalfCent ? (Math.round(usd * 50) * 2) / 100 : Number(usd.toFixed(2));
}

/**
 * The $/mo the next scan will write for a finding, given the entry that covers some of its resources,
 * if any. The same rule as `apply` and `_impact_left` in the agents' suppressions.py: change either
 * side and change both. Null for the agents that store no amount.
 */
function amountNow(stored: Finding, partial: Suppression | undefined): number | null {
  // What the scan worked out, before the last run took anything off.
  const full =
    suppressionDetails(stored)?.original_impact_usd_monthly ??
    stored.recommendation.estimated_impact_usd_monthly ??
    null;
  if (full === null || !partial) return full;

  const accepted = new Set(partial.resource_ids);
  const found = foundResourceIds(stored);
  const removed = found.filter((id) => accepted.has(id));
  const savings = (stored.metadata?.[SAVINGS_BY_ID_KEY] ?? {}) as Record<string, number>;
  if (Object.keys(savings).length > 0 && removed.every((id) => typeof savings[id] === "number")) {
    // Taken off the total, which also covers the resources with no room in the list. A saving is a
    // negative amount, and the rounding of the two must not leave a cost behind.
    const left = [...new Set(removed)].reduce((usd, id) => usd + savings[id]!, full);
    return toCents(Math.min(left, 0));
  }
  const total = found.length + unlistedCount(stored);
  return toCents(full * ((total - removed.length) / total));
}

/**
 * Return NEW finding objects whose meta.suppressed / meta.partially_suppressed hold the
 * EFFECTIVE (live) state, plus meta.suppression_pending = (effective !== baked, or an id the
 * last run took off is no longer covered), and whose $ amount is the one the next scan will write.
 * Give it stored findings, never its own output, or an accepted resource is taken off twice.
 * Never mutates the input. `suppressionsFor` yields the finding's-agent suppressions, or `null` when
 * that agent's suppressions.json could not be read, in which case the finding is returned unchanged
 * (keep what the run stored; the overlay is a display enhancement and must degrade gracefully, never
 * wrongly un-suppress on a read error).
 */
export function overlaySuppressions<T extends Finding>(
  findings: T[],
  suppressionsFor: (f: T) => Suppression[] | null,
  today: string,
): T[] {
  return findings.map((f) => {
    const sups = suppressionsFor(f);
    if (sups === null) return f;
    const eff = computeEffectiveSuppression(f, sups, today);
    // Asks only about the ids the last run took off, so neither the ids still listed nor the total
    // may count: with the total left in, the missing ids would read as resources nobody accepted.
    const onlyTakenOff = { ...f, resource: { ...f.resource, ids: [], total_count: null } };
    const uncovered =
      eff.partially_suppressed &&
      takenOff(f).length > 0 &&
      !computeEffectiveSuppression(onlyTakenOff, sups, today).suppressed;
    const pending =
      uncovered ||
      eff.suppressed !== metaBool(f, "suppressed") ||
      eff.partially_suppressed !== metaBool(f, "partially_suppressed");
    const partial = eff.partially_suppressed ? entriesInForce(f, sups, today).partial : undefined;
    return {
      ...f,
      recommendation: { ...f.recommendation, estimated_impact_usd_monthly: amountNow(f, partial) },
      metadata: {
        ...(f.metadata ?? {}),
        suppressed: eff.suppressed,
        partially_suppressed: eff.partially_suppressed,
        suppression_pending: pending,
      },
    };
  });
}
