// SPDX-License-Identifier: Apache-2.0
/**
 * Matching a resource identifier inside a piece of text. ONE implementation, two policies over
 * it: lib/brief-contract.ts layers an eligibility filter on top (a hit there deletes a whole
 * paragraph of model prose, so a coincidental match must be impossible), and
 * lib/reports/delivery-redaction.ts does not (a hit there masks one word inside a row that is
 * about that very resource). Keeping the primitive here is what stops the two from drifting.
 *
 * Pure: no I/O, no clock.
 */

/**
 * The bare id of a candidate resource string. Production strings are `aws:<service>:<kind>:<id>`,
 * FOUR colon-separated segments, because Resource.type is itself three. So the id is the segment
 * after the LAST colon. Splitting on the FIRST yields "ec2:instance:i-0abc" and never the bare
 * id, which is what made an earlier version of the brief contract's resource rule a verified
 * no-op while its assertions passed on a shape no agent emits.
 */
export function bareResourceId(resource: string): string {
  const colon = resource.lastIndexOf(":");
  return colon >= 0 ? resource.slice(colon + 1) : resource;
}

/**
 * Index of the next boundary-respecting occurrence of `token` in the already-lowercased `hay`,
 * at or after `from`, or -1. Shared by containsToken and replaceTokens so the two can never
 * disagree about what counts as a match.
 *
 * Boundary means "not flanked by an alphanumeric". Resource ids are full of "-", "." and "/",
 * so a \b regex would behave unpredictably and would need escaping; this needs neither.
 */
function findToken(hay: string, token: string, from: number): number {
  for (let i = from; ; ) {
    const at = hay.indexOf(token, i);
    if (at < 0) return -1;
    const before = at === 0 ? "" : hay[at - 1]!;
    const after = at + token.length >= hay.length ? "" : hay[at + token.length]!;
    if (!/[a-z0-9]/.test(before) && !/[a-z0-9]/.test(after)) return at;
    i = at + 1;
  }
}

/** Whether `token` occurs in `text` on alphanumeric boundaries. `token` must already be
 *  lowercase; `text` may be any case. */
export function containsToken(text: string, token: string): boolean {
  return findToken(text.toLowerCase(), token, 0) >= 0;
}

/**
 * Replace EVERY boundary-respecting occurrence of tokens in `text` with `replacement`, keeping
 * the rest of the text verbatim, original case included. Handles overlapping tokens via span
 * merging: when two identifiers overlap in the text, the entire overlapped region is replaced
 * with a single marker, so no fragment escapes.
 *
 * Scanning is done against the lowercased copy while slices are taken from the original, so the
 * output preserves case and the replacement text is never itself re-scanned.
 */
export function replaceTokens(text: string, tokens: string[], replacement: string): string {
  const hay = text.toLowerCase();

  // Collect every boundary-respecting match span for every token.
  const spans: Array<{ start: number; end: number }> = [];
  for (const token of tokens) {
    for (let cursor = 0; ; ) {
      const at = findToken(hay, token, cursor);
      if (at < 0) break;
      spans.push({ start: at, end: at + token.length });
      cursor = at + 1;
    }
  }

  if (spans.length === 0) return text;

  // Merge overlapping spans: sort by start, then merge any that overlap.
  // Genuine overlap is span.start < previous.end; spans that merely touch (===) stay separate.
  spans.sort((a, b) => a.start - b.start);
  const merged: Array<{ start: number; end: number }> = [];
  for (const span of spans) {
    if (merged.length > 0 && span.start < merged[merged.length - 1]!.end) {
      // Overlaps with the last merged span; expand its end if necessary.
      merged[merged.length - 1]!.end = Math.max(merged[merged.length - 1]!.end, span.end);
    } else {
      // No overlap; add as a new span.
      merged.push(span);
    }
  }

  // Build output in a single left-to-right pass.
  let out = "";
  let cursor = 0;
  for (const span of merged) {
    out += text.slice(cursor, span.start) + replacement;
    cursor = span.end;
  }
  return out + text.slice(cursor);
}
