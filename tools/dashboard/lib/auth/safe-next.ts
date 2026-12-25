// SPDX-License-Identifier: Apache-2.0
/** The longest `next` we will hand back to a redirect. Generous for a real deep link (the
 *  longest the app produces is a practice-scoped findings URL, well under 200) and short enough
 *  that a hostile value cannot be used to bloat a Location header. */
export const MAX_NEXT_LENGTH = 512;

/**
 * Sanitise a post-login `next` destination.
 *
 * `next` is client-supplied (the edge gate puts the blocked path on the query string, and the
 * login form round-trips it back through a hidden input), so it is untrusted. Only internal
 * absolute paths are allowed: anything else falls back to "/".
 *
 * Four rules, and each rejects a different thing:
 *
 * 1. **A leading "/" NOT followed by "/" or "\".** Rejects the protocol-relative form
 *    ("//evil.com") and the backslash form ("/\evil.com") that some browsers normalise into it. A
 *    bare "https://evil.com" fails the leading-"/" test.
 * 2. **No control characters, anywhere.** This value reaches a `Location` header. A raw CR or LF
 *    in a header value is the response-splitting shape, and a tab or NUL can shift how a parser
 *    reads the rest of the value. Nothing legitimate needs one: a real path carries them
 *    percent-encoded, which passes untouched.
 * 3. **A length cap.** Bounds what a hostile caller can push into that header.
 * 4. **No `.` or `..` path segment, plain or percent-encoded, with the path split on both `/` and
 *    `\`, which browsers treat alike.** Behind a customer domain the app
 *    lives under /app beside whatever else the customer maps there, and "/../tool" would leave it
 *    after sign-in or a refresh (customer-edition C finding 31). Only the path is checked; dots in
 *    the query or fragment are ordinary characters. URL parsing trims trailing spaces from the
 *    whole string before it resolves it, so the check reads the path without them ("/.. " is
 *    "/.."); what is returned is still the value as given.
 *
 * The QUERY STRING is deliberately allowed through, and rules 2 and 3 are what make that safe.
 * Before this the edge gate built `next` from `pathname` alone, so an unauthenticated deep link
 * arrived post-login stripped of its scope: `/findings?practice=<id>&showSuppressed=1`, the
 * best-practice checklist's own evidence link, silently landed a signed-out colleague on the
 * unscoped findings page. `?severity=` and `?focus=actionable` had always been lost the same way.
 *
 * This lives outside app/(auth)/login/actions.ts because that file is "use server", and a "use
 * server" module may only export async functions, so a plain helper cannot sit there. Keeping it
 * separate also makes the guard directly unit-testable, and lets the refresh route share it
 * rather than carrying the inline copy of the regex it used to.
 */
export function safeNext(next: unknown): string {
  const candidate = typeof next === "string" ? next : "";
  if (candidate.length > MAX_NEXT_LENGTH) return "/";
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1F\x7F]/.test(candidate)) return "/";
  if (!/^\/(?![/\\])/.test(candidate)) return "/";
  const path = candidate.replace(/ +$/, "").split(/[?#]/, 1)[0]!;
  const dotSegment = path.split(/[\\/]/).some((segment) => {
    const decoded = segment.replace(/%2e/gi, ".");
    return decoded === "." || decoded === "..";
  });
  return dotSegment ? "/" : candidate;
}
