// SPDX-License-Identifier: Apache-2.0
/**
 * An absolute dashboard URL: a base joined with a root-relative path (customer-edition C spec 4.7).
 *
 * `new URL(path, base)` replaces whatever path the base carries, so with the customer edition's
 * base "https://host/app" it silently dropped "/app" (spec 4.6 B). This joins by concatenation.
 *
 * - The base is `base` when one is passed, even "", and APP_BASE_URL (read at runtime) only when
 *   `base` is undefined. Whichever it ends up with, "" means no base.
 * - Trailing slashes on the base are trimmed, so "https://x/app/" cannot produce "//".
 * - appUrl("/", base) is the trimmed base alone when that base has a path ("https://h/app", never
 *   "https://h/app/"), matching appPath("/"); a bare origin keeps its "/".
 * - With no base it returns `path` alone, which is what the jobs readers produced from "" before.
 * - `base` must be an absolute URL (for example "https://h" or "https://h/app") or "" (no base).
 *   Every producer is absolute today, and hasPath relies on it, which is how the root rule below
 *   tells a base with a path from a bare origin.
 * - A path starting with "//" or "/\" is refused, for every base including none: it is a
 *   network-path reference that a browser resolves to another host (and treats "\" as "/" in an
 *   http(s) URL). URL parsing removes tab, LF and CR from its input before it reads the path, so
 *   the check runs on the path with those three removed (a slash, a tab, then another slash is
 *   refused too). The path is refused as given, never cleaned.
 *
 * Imports nothing: the jobs bundle uses it, and esbuild builds that outside Next, so no app module
 * rides in with it. It reads only APP_BASE_URL, which both the web and the jobs function receive at
 * runtime.
 */
export function appUrl(path: string, base?: string): string {
  if (!path.startsWith("/")) {
    throw new Error(`appUrl needs a path starting with "/", got "${path}"`);
  }
  if (/^\/[\/\\]/.test(path.replace(/[\t\n\r]/g, ""))) {
    throw new Error(`appUrl needs a root-relative path, not "${path}"`);
  }
  const raw = base === undefined ? (process.env.APP_BASE_URL ?? "") : base;
  const trimmed = raw.replace(/\/+$/, "");
  if (trimmed === "") return path;
  if (path === "/" && hasPath(trimmed)) return trimmed;
  return trimmed + path;
}

/** True when an absolute URL string carries a path after its origin ("https://h/app"). */
function hasPath(url: string): boolean {
  const scheme = url.indexOf("://");
  return scheme !== -1 && url.indexOf("/", scheme + 3) !== -1;
}
