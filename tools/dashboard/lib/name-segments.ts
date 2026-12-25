// SPDX-License-Identifier: Apache-2.0
/** Splits prose around the resource names in it, so they can be styled or ranked. Pure. */

export interface NameSegment {
  text: string;
  isName: boolean;
}

/**
 * Whole words only, unlike lib/resource-tokens.ts, whose looser boundary finds `orders-db` inside
 * `orders-db-2`. A name with no digit or punctuation is left alone: a bucket called `backups` must
 * not restyle the ordinary word. Joined, the parts are the text.
 */
export function splitNames(text: string, names: readonly string[]): NameSegment[] {
  const known = new Set(names.filter((n) => /[0-9_./:-]/.test(n)));
  const parts: NameSegment[] = [];
  let end = 0;
  for (const { 0: word, index } of text.matchAll(/[A-Za-z0-9_@+#$./:-]+/g)) {
    // As it is first, then without the punctuation that ends a clause.
    const name = [word, word.replace(/[.:/-]+$/, "")].find((w) => known.has(w));
    if (name === undefined) continue;
    if (index > end) parts.push({ text: text.slice(end, index), isName: false });
    parts.push({ text: name, isName: true });
    end = index + name.length;
  }
  if (end < text.length) parts.push({ text: text.slice(end), isName: false });
  return parts;
}
