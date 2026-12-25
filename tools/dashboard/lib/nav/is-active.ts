// SPDX-License-Identifier: Apache-2.0
export interface IsActiveOptions {
  /** Deeper routes that carry their own rail entry, so this ancestor yields them rather than
   *  highlighting alongside: /settings must stay dark on /settings/profile, which the identity
   *  link owns. Subtractive. */
  exclude?: string[];
  /** Extra route prefixes this entry owns even though it does not prefix them. Additive, and the
   *  reason it exists: Fleet lives at /fleet but owns /agents/[id], because no rail entry points
   *  at /agents any more. `exclude` cannot express this, since it can only turn a match off. */
  match?: string[];
}

const under = (pathname: string, prefix: string): boolean =>
  pathname === prefix || pathname.startsWith(prefix + "/");

/** True when `href` is the current route, an ancestor of it, or one of `match`.
 *  The home route ("/") matches only exactly so it isn't "active" everywhere. */
export function isActive(pathname: string, href: string, opts?: IsActiveOptions): boolean {
  // Checked first, so an excluded route stays dark however it would otherwise have matched.
  if (opts?.exclude?.some((e) => under(pathname, e))) return false;
  if (href === "/") return pathname === "/";
  if (under(pathname, href)) return true;
  return opts?.match?.some((m) => under(pathname, m)) ?? false;
}
