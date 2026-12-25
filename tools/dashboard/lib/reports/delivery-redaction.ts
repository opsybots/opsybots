// SPDX-License-Identifier: Apache-2.0
/**
 * The delivery-time half of the weekly brief's privacy contract (#251).
 *
 * enforceBriefContract repairs MODEL prose, but when a priority's title names a resource it
 * substitutes the candidate's own code-rendered title, and agent titles embed resource names
 * routinely ("EKS cluster {name} on Kubernetes {version} nearing standard support end"). That
 * substitution is the ONLY route by which a code-rendered identifier reaches a digest: the
 * no-LLM path sets degraded: true, and both deliver.ts and deliver-slack.ts skip degraded
 * snapshots, so the mechanical path has never delivered anything.
 *
 * Pure: no I/O, no clock, so every rule is testable against hand-built adversarial input.
 */
import type { PriorityRow } from "@/lib/brief-compose";
import { bareResourceId, replaceTokens } from "@/lib/resource-tokens";

/** What a masked identifier is replaced with in a delivered digest. */
export const HIDDEN = "[hidden]";

/**
 * Below four characters an identifier is indistinguishable from an abbreviation ("ec2", "log",
 * "api") and masking it would make the row unreadable.
 *
 * There is deliberately NO "looks machine-generated" filter here, unlike brief-contract.ts. That
 * filter exists because a hit there deletes a whole paragraph, so a coincidental match destroys
 * good prose. Here the text is ABOUT the resource, so masking a coincidental word match is still
 * correct output: a bucket genuinely named "backups" should not appear in the digest, and the row
 * that names it is the row that is about it.
 */
const MIN_TOKEN_LENGTH = 4;

/** Lowercased tokens for one priority: each resource string in full, plus its bare id. */
function tokensFor(p: PriorityRow): string[] {
  const out = new Set<string>();
  for (const r of p.resources) {
    if (r.length >= MIN_TOKEN_LENGTH) out.add(r.toLowerCase());
    const id = bareResourceId(r);
    if (id.length >= MIN_TOKEN_LENGTH) out.add(id.toLowerCase());
  }
  return [...out];
}

export interface RedactedPriorities {
  rows: PriorityRow[];
  /** How many FIELDS were masked (0, 1 or 2 per row), regardless of how many hits each held.
   *  A count only: never the token, never the text. Logging either would put the customer's
   *  resource id into the dashboard's CloudWatch, which is what this module exists to prevent. */
  redactions: number;
}

/**
 * Mask every resource identifier a priority names out of its OWN title and rationale.
 *
 * Per-priority on purpose. A row is checked against its own resources, not every priority's:
 * the substituted title comes from the lead candidate of the row it sits in, so widening the
 * token set would raise the over-redaction rate on every row for a case that does not occur.
 *
 * A row with nothing to mask is returned by reference, not copied.
 */
export function redactPrioritiesForDelivery(priorities: PriorityRow[]): RedactedPriorities {
  let redactions = 0;
  const rows = priorities.map((p) => {
    const tokens = tokensFor(p);
    if (tokens.length === 0) return p;
    const title = replaceTokens(p.title, tokens, HIDDEN);
    const rationale = replaceTokens(p.rationale, tokens, HIDDEN);
    if (title === p.title && rationale === p.rationale) return p;
    if (title !== p.title) redactions++;
    if (rationale !== p.rationale) redactions++;
    return { ...p, title, rationale };
  });
  return { rows, redactions };
}
