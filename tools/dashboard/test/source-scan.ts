// SPDX-License-Identifier: Apache-2.0
import { readFileSync, readdirSync } from "node:fs";
import { resolve, join, relative, sep } from "node:path";
import { expect } from "vitest";

/**
 * Source-walking helpers for the dashboard's drift gates:
 *
 * - lib/audit/coverage.test.ts: every "use server" module under app/ and lib/ has each of its
 *   exports classified for auditing (lib/audit/coverage.ts);
 * - lib/base-path-drift.test.ts: every path the app writes by hand carries the customer build's
 *   basePath, and every cookie write goes through lib/app-cookies.ts (customer-edition C spec 4.6).
 *
 * The walk, the directive check and the export extractor moved here from coverage.test.ts
 * unchanged, so the gates find the same files and read the same exports. Test-only: no PRODUCTION
 * code under app/, lib/ or components/ imports this module (only tests do, for these gates and for
 * DASHBOARD_ROOT), and exportedActions asserts with vitest's `expect`, so it only runs inside a
 * test.
 */

/** tools/dashboard. Every path the two registries name is relative to it. */
export const DASHBOARD_ROOT = resolve(__dirname, "..");

/** An absolute path in the registries' form: relative to DASHBOARD_ROOT, forward slashes. */
export function toDashboardRelative(full: string): string {
  return relative(DASHBOARD_ROOT, full).split(sep).join("/");
}

/** The exported server actions of the "use server" module at `rel` (relative to DASHBOARD_ROOT). */
export function exportedActions(rel: string): string[] {
  const src = readFileSync(resolve(DASHBOARD_ROOT, rel), "utf8");
  const names = [...src.matchAll(/^export async function (\w+)/gm)].map((m) => m[1]!);

  // Guard the extractor itself: if a file starts using a different export form, the regex would
  // silently skip it and the gate would pass while covering nothing. Counting `export ` keeps that
  // honest. Type-only exports are excluded because they are not actions.
  const exportLines = [...src.matchAll(/^export (?!type |interface )/gm)].length;
  expect(
    names.length,
    `${rel}: found ${names.length} "export async function" declarations but ${exportLines} ` +
      `exports overall (excluding "export type"/"export interface"). This extractor can only see ` +
      `an action shaped exactly like "export async function name(...)", so ANY other export shape ` +
      `in this file is invisible to it, including an arrow-function action ` +
      `("export const foo = async () => {...}") that Next.js still treats as a real server action. ` +
      `Two ways this can be legitimate, and what to do about each: (1) the extra export IS an ` +
      `action in a shape the gate can't see, e.g. an arrow function. Rewrite it as ` +
      `"export async function name(...)" so the gate can see it, then classify it in ` +
      `AUDIT_COVERAGE. (2) the extra export is NOT an action at all, e.g. a plain "export const ` +
      `SOME_LIMIT = 50" or a re-exported type helper. Move it out of this file into its own ` +
      `module: an actions.ts file is scanned on the assumption that every export in it is either ` +
      `an action or a type/interface, and that assumption is what makes this count meaningful.`,
  ).toBe(exportLines);

  return names;
}

/**
 * Shared recursion for `walk` and `walkAnyScriptExtension`: append every non-test file under `dir`
 * whose basename `matches` accepts to `out`, as absolute paths. Skips node_modules and
 * dot-directories.
 */
function walkFiltered(dir: string, out: string[], matches: (name: string) => boolean): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "node_modules" || entry.name.startsWith(".")) continue;
      walkFiltered(full, out, matches);
      continue;
    }
    if (!entry.isFile()) continue;
    if (!matches(entry.name)) continue;
    out.push(full);
  }
}

/**
 * Append every non-test .ts/.tsx file under `dir` to `out`, as absolute paths. Skips node_modules
 * and dot-directories.
 */
export function walk(dir: string, out: string[]): void {
  walkFiltered(dir, out, (name) => /\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name));
}

/**
 * Like `walk`, but not narrowed to .ts/.tsx: it also picks up .js/.jsx, because a Next metadata
 * route (`opengraph-image`, `sitemap`, ...) is legally a .js file, and `walk`'s narrower filter
 * would silently miss one.
 */
export function walkAnyScriptExtension(dir: string, out: string[]): void {
  walkFiltered(dir, out, (name) => /\.[jt]sx?$/.test(name) && !/\.test\.[jt]sx?$/.test(name));
}

/**
 * True when `"use server"` is part of the file's DIRECTIVE PROLOGUE: the run of standalone
 * string-literal statements ECMAScript allows at the very top of a module, before any other
 * statement. Comments and whitespace are trivia stripped before that prologue is even parsed, and
 * a directive prologue can hold more than one such statement (`"use strict"; "use server";` is
 * legal), so a leading `// comment`, a leading blank line, or a leading `"use strict";` ahead of
 * the real directive does NOT break it. An earlier version of this check anchored on the file's
 * literal first character (`src.startsWith('"use server";')`) instead, and three files shaped
 * exactly like that (a comment, a blank line, and `"use strict";`, each placed ahead of a real,
 * unclassified `export async function`) sailed through the gate at 18/18 green. That is a false
 * NEGATIVE: a real action file silently outside AUDIT_COVERAGE's scope, which is the one failure
 * mode this entire task exists to prevent. So this walk deliberately skips leading trivia and
 * leading non-"use server" directive strings before giving up, rather than matching only the exact
 * character sequence real files happen to be written with today.
 *
 * The bias stays toward OVER-detection on purpose: a file this returns true for that turns out not
 * to need an entry fails coverage.test.ts loudly and is a one-line manifest fix (see the two false
 * positives below, both handled correctly: an inline action's `"use server"` sits deep inside a
 * JSX prop in a page, not in the prologue, and lib/auth/safe-next.ts's mention is
 * inside a leading block comment, which is trivia this walk skips WHOLESALE, string contents
 * included, rather than scanning past a comment's raw bytes for the phrase). A file this returns
 * false for drops silently out of scope, which is the failure direction this gate cannot afford.
 */
export function hasLeadingUseServerDirective(src: string): boolean {
  let rest = src;
  for (;;) {
    const trimmed = rest.replace(/^\s+/, "");
    if (trimmed !== rest) {
      rest = trimmed;
      continue;
    }
    if (rest.startsWith("//")) {
      const nl = rest.indexOf("\n");
      rest = nl === -1 ? "" : rest.slice(nl + 1);
      continue;
    }
    if (rest.startsWith("/*")) {
      const close = rest.indexOf("*/");
      rest = close === -1 ? "" : rest.slice(close + 2);
      continue;
    }
    if (/^["']use server["']\s*;?/.test(rest)) return true;
    // Some OTHER directive-prologue statement ahead of it (e.g. "use strict";): skip past it and
    // keep looking, since a real prologue can hold several before the code proper starts.
    const otherDirective = /^(["'])(?:[^\\]|\\.)*?\1\s*;?/.exec(rest);
    if (otherDirective) {
      rest = rest.slice(otherDirective[0].length);
      continue;
    }
    // Real code: the directive prologue is over and "use server" was never in it.
    return false;
  }
}

export function isServerActionFile(path: string): boolean {
  return hasLeadingUseServerDirective(readFileSync(path, "utf8"));
}

// ---- Shared by the basePath readers below ------------------------------------------------------
//
// They read source TEXT, not an AST. This repo's TypeScript is 7.0, the native compiler, whose npm
// package exposes no stable compiler API (its main export is only the version, plus an
// experimental `unstable/sync` entry that drives the native binary), and no JavaScript parser is a
// declared dependency. So each reader handles exactly the shapes its gate's files are written in.

/**
 * The index just past the comment or string literal that starts at `i`, or `i` itself when none
 * does. A template literal is skipped to its closing backtick without interpreting `${...}`, which
 * is enough for the tags and call arguments this module reads.
 */
function skipLiteral(src: string, i: number): number {
  if (src.startsWith("//", i)) {
    const nl = src.indexOf("\n", i);
    return nl === -1 ? src.length : nl + 1;
  }
  if (src.startsWith("/*", i)) {
    const end = src.indexOf("*/", i + 2);
    return end === -1 ? src.length : end + 2;
  }
  const quote = src[i];
  if (quote === '"' || quote === "'" || quote === "`") {
    let j = i + 1;
    while (j < src.length && src[j] !== quote) j += src[j] === "\\" ? 2 : 1;
    return j + 1;
  }
  return i;
}

// ---- Readers for the basePath drift gate (lib/base-path-drift.test.ts) -------------------------
//
// Customer-edition C spec 4.6. Next adds the build's basePath to <Link>, redirect(), router
// navigation, the proxy's nextUrl and its own asset URLs, and to nothing else, so every path the app
// writes by hand must go through appPath (or appUrl, for an absolute URL). These readers find the
// shapes that bypass both. They read raw TEXT, comments included (a bias toward
// over-detection): a comment that quotes a forbidden shape fails the gate and is reworded. A path
// first built into a variable is out of their reach; spec 4.6 lists the six such sites, and each
// has its own test.

/** One hand-written root path the gate found: what kind, where, and the text around it. */
export interface RootPathHit {
  kind: string;
  index: number;
  text: string;
}

const hit = (kind: string, src: string, index: number): RootPathHit => ({
  kind,
  index,
  text: src.slice(index, index + 80).split("\n")[0]!.trim(),
});

/** A quote character followed by "/" and not "//": a root-relative literal's opening. */
function opensRootLiteral(s: string, i: number): boolean {
  const q = s[i];
  return (q === '"' || q === "'" || q === "`") && s[i + 1] === "/" && s[i + 2] !== "/";
}

/** The index of the "}" that closes the expression whose "{" is at `open`, or the end of `s`. */
function closingBrace(s: string, open: number): number {
  let depth = 0;
  let i = open;
  while (i < s.length) {
    const next = skipLiteral(s, i);
    if (next !== i) {
      i = next;
      continue;
    }
    if (s[i] === "{") depth++;
    else if (s[i] === "}" && --depth === 0) return i;
    i++;
  }
  return s.length;
}

/** `expr` with every balanced appPath(...) and appUrl(...) call removed, literals skipped. */
function withoutPathHelpers(expr: string): string {
  const call = /\b(?:appPath|appUrl)\s*\(/y;
  let out = "";
  let i = 0;
  while (i < expr.length) {
    const literalEnd = skipLiteral(expr, i);
    if (literalEnd !== i) {
      out += expr.slice(i, literalEnd);
      i = literalEnd;
      continue;
    }
    call.lastIndex = i;
    const m = call.exec(expr);
    if (!m) {
      out += expr[i];
      i++;
      continue;
    }
    let depth = 1;
    i += m[0].length;
    while (i < expr.length && depth > 0) {
      const next = skipLiteral(expr, i);
      if (next !== i) {
        i = next;
        continue;
      }
      if (expr[i] === "(") depth++;
      else if (expr[i] === ")") depth--;
      i++;
    }
    out += " ";
  }
  return out;
}

/** True when a root-relative string or template literal opens anywhere in `s`, outside other literals. */
function holdsRootLiteral(s: string): boolean {
  let i = 0;
  while (i < s.length) {
    if (opensRootLiteral(s, i)) return true;
    const next = skipLiteral(s, i);
    i = next !== i ? next : i + 1;
  }
  return false;
}

/**
 * A root-relative string or template literal as the href, src or action of an intrinsic element
 * (<a>, <img>, <form>, <link>, <script>). Reads each tag to its closing ">" at brace depth zero,
 * skipping string literals and comments, so multi-line tags and arrow functions in attributes are
 * read whole. Throws when a tag never closes, rather than skipping it.
 *
 * A plain value (href="/x") is flagged when it opens with a root literal. A `{...}` value is read
 * whole: every balanced appPath(...) and appUrl(...) call is removed from the expression, and what
 * is left is flagged if a root-relative literal opens anywhere in it, so a conditional
 * (`c ? "/a" : "/b"`), a fallback (`x ?? "/brand/x.png"`) and a parenthesised literal are read as
 * well as a bare one. An expression that merely compares against a root literal is flagged too:
 * restructure it rather than exempt it. Named limit: it reads only <a>, <img>, <form>, <link> and
 * <script>, and only href, src and action (spec 4.6's list), so `formAction` and `srcSet` are out
 * of its reach.
 */
export function intrinsicRootPathAttributes(src: string): RootPathHit[] {
  const hits: RootPathHit[] = [];
  for (const m of src.matchAll(/<(a|img|form|link|script)(?=[\s/>])/g)) {
    const start = m.index!;
    let i = start + m[0].length;
    let depth = 0;
    let end = -1;
    while (i < src.length) {
      const next = skipLiteral(src, i);
      if (next !== i) {
        i = next;
        continue;
      }
      const c = src[i];
      if (c === "{") depth++;
      else if (c === "}") depth--;
      else if (c === ">" && depth === 0) {
        end = i;
        break;
      }
      i++;
    }
    if (end === -1) {
      throw new Error(`an <${m[1]}> tag at offset ${start} never closes; this reader cannot read it`);
    }
    const tag = src.slice(start, end);
    for (const a of tag.matchAll(/\s(href|src|action)\s*=\s*/g)) {
      const j = a.index! + a[0].length;
      const flagged =
        tag[j] === "{"
          ? holdsRootLiteral(withoutPathHelpers(tag.slice(j + 1, closingBrace(tag, j))))
          : opensRootLiteral(tag, j);
      if (flagged) hits.push(hit(`<${m[1]} ${a[1]}>`, src, start));
    }
  }
  return hits;
}

/**
 * fetch(, sendBeacon( or new Request( with a root-relative literal first argument. Whitespace and a
 * type argument may sit before the parenthesis (`fetch ("/x")`, `fetch<T>("/x")`).
 */
export function rootPathCalls(src: string): RootPathHit[] {
  return [...src.matchAll(/\b(?:(fetch|sendBeacon)|new\s+(Request))\s*(?:<[^()]*?>)?\s*\(\s*/g)]
    .filter((m) => opensRootLiteral(src, m.index! + m[0].length))
    .map((m) => hit(m[1] ? `${m[1]}()` : "new Request()", src, m.index!));
}

/**
 * In a file exporting metadata or generateMetadata: a root-relative url, shortcut, icon or apple
 * entry. Named limits: it reads only the first element of an array, and it does not read the
 * `icons: "/x"` shorthand or an arrow `generateMetadata`; app/layout.test.ts pins the one real
 * site.
 */
export function rootPathMetadataIcons(src: string): RootPathHit[] {
  if (!/export\s+(?:const\s+metadata\b|(?:async\s+)?function\s+generateMetadata\b)/.test(src)) return [];
  return [...src.matchAll(/\b(url|shortcut|icon|apple)\s*:\s*\[?\s*/g)]
    .filter((m) => opensRootLiteral(src, m.index! + m[0].length))
    .map((m) => hit(`metadata ${m[1]}`, src, m.index!));
}

/**
 * new URL with a root-relative literal first argument and ANY second argument: a root literal
 * resolved against a base drops the base's own path, which in the customer build is "/app", and a
 * base held in a variable (`const base = authRedirectBase(request)`) is as exposed as one written
 * inline. Join with appUrl(path, base) instead. A one-argument call and a non-literal first
 * argument are not flagged. The literal's end is found with skipLiteral, so a template literal
 * holding a backtick inside its own `${...}` ends early and is not read; none exists in the tree.
 * Named limit: it does not read a concatenated (`"/x" + n`), parenthesized or `as`-cast first
 * argument.
 */
export function rootPathNewUrl(src: string): RootPathHit[] {
  const comma = /\s*,/y;
  return [...src.matchAll(/\bnew\s+URL\s*\(\s*/g)]
    .filter((m) => {
      const at = m.index! + m[0].length;
      if (!opensRootLiteral(src, at)) return false;
      comma.lastIndex = skipLiteral(src, at);
      return comma.test(src);
    })
    .map((m) => hit("new URL(root, base)", src, m.index!));
}

/** The types a cookie store has: lib/app-cookies.ts's CookieStore and the ones Next's own types name. */
const COOKIE_STORE_TYPES = "CookieStore|ReadonlyRequestCookies|RequestCookies|ResponseCookies";

/**
 * A .set( or .delete( on a Next cookie store, or on any `.cookies` object (a NextResponse's). A
 * store is a name the file binds to one in either of two ways: assigned `await cookies()` (`const`,
 * `let` or `var`, with or without a type annotation or parentheses) in a file importing from
 * next/headers, or annotated with a cookie-store type (a parameter or a typed binding) in any file,
 * since a helper that takes the store as a parameter may import only the type. A type annotation
 * counts when it STARTS with one of the store types (so `CookieStore | undefined` counts, while
 * `undefined | CookieStore` and `Readonly<CookieStore>` do not) or contains `typeof cookies`
 * (`Awaited<ReturnType<typeof cookies>>`). `(await cookies())` itself counts too. Every write
 * pattern tolerates optional chaining, a non-null assertion and spacing (`jar?.delete(`,
 * `jar!.set(`, `s.set (`, `res.cookies .delete(`), all of which compile. Next defaults the path to
 * "/" when none is given, so writes go through lib/app-cookies.ts's helpers; the gate exempts that
 * file, whose own helpers are the typed-parameter shape this reader must see for the exemption to
 * mean anything.
 */
export function directCookieWrites(src: string): RootPathHit[] {
  const hits: RootPathHit[] = [];
  const importsNextHeaders = /from\s*["']next\/headers["']/.test(src);
  // `.`, `?.` or `!.`, with spacing around it, then the write method and its opening parenthesis.
  const MEMBER = String.raw`\s*(?:\?\.|!\.|\.)\s*(set|delete)\s*\(`;
  // A Set: every function's own `const store = await cookies()` names the same variable again.
  const stores = new Set<string>();
  if (importsNextHeaders) {
    const assigned = /(?:const|let|var)\s+(\w+)(?:\s*:\s*[\w.<>\[\]| ]+)?\s*=\s*\(?\s*await\s+cookies\(\)\s*\)?/g;
    for (const m of src.matchAll(assigned)) stores.add(m[1]!);
  }
  for (const m of src.matchAll(new RegExp(`\\b(\\w+)\\s*\\??\\s*:\\s*(?:${COOKIE_STORE_TYPES})\\b`, "g"))) {
    stores.add(m[1]!);
  }
  // A type annotation that contains `typeof cookies`, up to the next `=`, `;`, `,` or bracket.
  for (const m of src.matchAll(/\b(\w+)\s*\??\s*:\s*[^=;,(){}\n]*?\btypeof\s+cookies\b/g)) {
    stores.add(m[1]!);
  }
  for (const name of stores) {
    for (const m of src.matchAll(new RegExp(`\\b${name}${MEMBER}`, "g"))) {
      hits.push(hit(`cookie store .${m[1]}()`, src, m.index!));
    }
  }
  if (importsNextHeaders) {
    for (const m of src.matchAll(new RegExp(String.raw`\(\s*await\s+cookies\(\)\s*\)` + MEMBER, "g"))) {
      hits.push(hit(`cookie store .${m[1]}()`, src, m.index!));
    }
  }
  for (const m of src.matchAll(new RegExp(String.raw`\.cookies` + MEMBER, "g"))) {
    hits.push(hit(`.cookies.${m[1]}()`, src, m.index!));
  }
  return hits;
}

/**
 * A document.cookie write whose Path is not `${appPath("/")}` (or that sets no Path at all). The
 * value is either a string or template literal, which must contain that form itself, or a call to
 * a builder, accepted only when the same file contains the form (a builder lets a test pin the cookie
 * it writes). Named limit: a builder call is accepted whenever the file holds the appPath form
 * ANYWHERE, not only inside that builder.
 */
const APP_PATH_COOKIE = 'Path=${appPath("/")}';

export function documentCookieWrites(src: string): RootPathHit[] {
  const hits: RootPathHit[] = [];
  for (const m of src.matchAll(/document\.cookie\s*=\s*/g)) {
    const at = m.index! + m[0].length;
    const end = skipLiteral(src, at);
    const isLiteral = end !== at;
    const lineEnd = src.indexOf("\n", at);
    const value = isLiteral ? src.slice(at, end) : src.slice(at, lineEnd === -1 ? undefined : lineEnd);
    const ok = isLiteral
      ? value.includes(APP_PATH_COOKIE)
      : /^\w+\(/.test(value) && src.includes(APP_PATH_COOKIE);
    if (!ok) hits.push(hit("document.cookie", src, m.index!));
  }
  return hits;
}
