// SPDX-License-Identifier: Apache-2.0
export interface IsActiveOptions {
  /** Extra route prefixes this entry owns even though it does not prefix them: Fleet lives at
   *  /fleet but owns /agents/[id], because no rail entry points at /agents any more. */
  match?: string[];
}

const under = (pathname: string, prefix: string): boolean =>
  pathname === prefix || pathname.startsWith(prefix + "/");

/** True when `href` is the current route, an ancestor of it, or one of `match`.
 *  The home route ("/") matches only exactly so it isn't "active" everywhere. */
export function isActive(pathname: string, href: string, opts?: IsActiveOptions): boolean {
  if (href === "/") return pathname === "/";
  if (under(pathname, href)) return true;
  return opts?.match?.some((m) => under(pathname, m)) ?? false;
}
