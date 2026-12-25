// SPDX-License-Identifier: Apache-2.0
// Reads React's static markup the way the tests need it: as text, and as Executive mode shows it.

const ENTITIES: Record<string, string> = {
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&#x27;": "'",
  "&amp;": "&",
};

/** The text with tags removed. It adds no space where a tag was. */
export function textOf(html: string): string {
  return html.replace(/<!--.*?-->|<[^>]*>/g, "").replace(/&(lt|gt|quot|#x27|amp);/g, (e) => ENTITIES[e]!);
}

const TAG = /<(\/?)([a-zA-Z][\w-]*)((?:"[^"]*"|'[^']*'|[^>"'])*)>/g;
const VOID = new Set(["area", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"]);

function isTechnicalOnly(attributes: string): boolean {
  const classes = /\sclass="([^"]*)"/.exec(attributes)?.[1] ?? "";
  return classes.split(/\s+/).includes("technical-only");
}

/** The markup with every `technical-only` element removed, which is what Executive mode shows. */
export function executive(html: string): string {
  let out = "";
  let kept = 0; // where the next stretch to keep starts
  let open: { name: string; depth: number } | null = null; // the element being removed
  for (const match of html.matchAll(TAG)) {
    const [tag, slash, name, attributes] = match as unknown as [string, string, string, string];
    const end = match.index + tag.length;
    const alone = attributes.endsWith("/") || VOID.has(name);
    if (open) {
      if (name !== open.name || alone) continue;
      open.depth += slash ? -1 : 1;
      if (open.depth === 0) {
        kept = end;
        open = null;
      }
    } else if (!slash && isTechnicalOnly(attributes)) {
      out += html.slice(kept, match.index);
      if (alone) kept = end;
      else open = { name, depth: 1 };
    }
  }
  return open ? out : out + html.slice(kept);
}
