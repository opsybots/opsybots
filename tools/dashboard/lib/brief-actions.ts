// SPDX-License-Identifier: Apache-2.0
// The Overview's ranked actions: the weekly report's priorities, linked into the findings behind
// them. Pure zero-dependency leaf: no I/O, no server-only, and it names no other module's types.
//
// The href is composed HERE and nowhere else, so the card and the findings page cannot disagree
// about the parameter name. Phase 3 already paid for that lesson once, when five pillar cards
// deep-linked a query string a redirect silently dropped.

/** The query parameter /findings reads its id scope from. */
export const FINDING_IDS_PARAM = "ids";

/**
 * The query parameter carrying a capped group's TRUE size, set only when the href had to drop ids
 * (#789). A count may travel in a URL; a title may not, since a priority's title can carry a
 * customer resource name. So the page says "the first 20 of 34" from the number alone.
 */
export const FINDING_IDS_TOTAL_PARAM = "total";

/** Largest size `parseFindingIdsTotal` accepts: six digits, so a hand-edited URL cannot print an absurd figure. */
const FINDING_IDS_TOTAL_PATTERN = /^[0-9]{1,6}$/;

/**
 * Ids carried in one link, and accepted from one URL.
 *
 * A priority groups a handful of findings, so this is slack rather than a real constraint on the
 * product; it exists so a hand-edited URL cannot drive an unbounded filter and so an href stays a
 * sane length. The action's `findingCount` still reports the true size of the group, and a capped
 * href carries that size too (FINDING_IDS_TOTAL_PARAM), so /findings says it shows only the first.
 */
export const FINDING_IDS_MAX = 20;

/** Default number of actions the brief card shows. Spec 1.3: three. */
const BRIEF_ACTION_LIMIT = 3;

/**
 * The minimum a ranked action needs, and deliberately the WIDEST type this module accepts.
 *
 * Both shapes satisfy it: `PriorityRow` (off the archived report) and a raw
 * `BriefNarrative.priorities` entry. Naming a concrete type here would push a raw narrative entry
 * through `composeReport`, which resolves finding ids against `input.candidates`, a FULL-tier
 * field. Nothing on the card renders what that resolution buys.
 */
export interface RankedAction {
  title: string;
  rationale: string;
  findingIds: string[];
}

export interface BriefAction {
  /** Position in the list shown, 1-based. Not read off PriorityRow.rank, which is the same
   *  number by construction and absent from a raw narrative priority. */
  rank: number;
  title: string;
  rationale: string;
  /** Deep link into the findings this action was derived from. */
  href: string;
  /** The TRUE size of the group, which can exceed the ids the href carries. */
  findingCount: number;
}

/** Read the id scope off a URL. Trims, drops blanks, caps at FINDING_IDS_MAX. */
export function parseFindingIds(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, FINDING_IDS_MAX);
}

/**
 * Read a capped link's true group size off a URL. Null unless it is a whole number larger than the
 * ids the link carried: anything else means nothing was dropped, or the URL was edited, and the
 * page must not claim a cap it cannot vouch for.
 */
export function parseFindingIdsTotal(raw: string | undefined, carried: number): number | null {
  if (!raw || !FINDING_IDS_TOTAL_PATTERN.test(raw)) return null;
  const total = Number(raw);
  return total > carried ? total : null;
}

/**
 * The sentence /findings adds under its id-scope banner when the link that brought the reader there
 * dropped ids, so the page never presents the first FINDING_IDS_MAX as the whole action (#789).
 * Null when nothing was dropped.
 */
export function cappedScopeNote(carried: number, total: number | null): string | null {
  if (total === null || total <= carried) return null;
  return `Only the first ${carried} of that action's ${total} findings fit in one link.`;
}

/** The findings link for a set of ids. Callers with no ids should render no link at all;
 *  buildBriefActions below drops those rows rather than emitting a scope of nothing. A group
 *  larger than FINDING_IDS_MAX also carries its true size, so the page can say it was capped. */
export function findingsHrefForIds(ids: string[]): string {
  const q = new URLSearchParams();
  q.set(FINDING_IDS_PARAM, ids.slice(0, FINDING_IDS_MAX).join(","));
  if (ids.length > FINDING_IDS_MAX) q.set(FINDING_IDS_TOTAL_PARAM, String(ids.length));
  return `/findings?${q.toString()}`;
}

/**
 * Ranked priorities as linked actions for the Overview's brief card.
 *
 * Every finding id in the group reaches the href, never just `PriorityRow.agentId`: that field is
 * `group[0]`'s, and a priority routinely spans agents (an IAM key beside a public bucket), so an
 * agent link would land on a page missing half of what the row named. It is also one of the fields
 * this module deliberately does not require, for the reason on RankedAction above.
 *
 * Deliberately NOT delivery-redacted. `redactPrioritiesForDelivery` guards the outbound boundary,
 * where a resource name leaves the customer's control; /reports renders these unredacted in-app
 * and so does this.
 */
export function buildBriefActions(
  rows: RankedAction[],
  limit: number = BRIEF_ACTION_LIMIT,
): BriefAction[] {
  return rows
    .filter((p) => p.findingIds.length > 0)
    .slice(0, limit)
    .map((p, i) => ({
      rank: i + 1,
      title: p.title,
      rationale: p.rationale,
      href: findingsHrefForIds(p.findingIds),
      findingCount: p.findingIds.length,
    }));
}
