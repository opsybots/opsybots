// SPDX-License-Identifier: Apache-2.0
import { NextResponse, type NextRequest } from "next/server";
import { verifyIdToken } from "./verify";
import { ID_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE } from "./cookie-names";
import { recordSigninAttempt, tooManyRequestsResponse } from "@/lib/auth/signin-rate-limit";

// "/api/unsubscribe" is the RFC 8058 one-click POST endpoint (#188). It must be reachable
// unauthenticated for the same reason "/unsubscribe" is: a mail client acts on it with no session,
// and the token in the path IS the credential.
// "/api/client-error" is the browser error boundaries' beacon (#474). It must be reachable with
// no session for the same reason the boundaries themselves must render without one: the login
// page can crash too, and that is the crash a customer can least work around. It is
// info-only and never alarmed, so an unauthenticated caller cannot page anyone through it; the
// route's own guards bound the rest.
// "/api/internal" was here for POST /api/internal/sweep, which no longer exists: the background
// jobs run in their own Lambda. Removed rather than left in place, because an allowlist prefix
// with no routes behind it is a trap: the next route added under /api/internal/ would be
// unauthenticated at the edge and nothing would say so.
const ALLOW_PREFIXES = ["/login", "/unsubscribe", "/api/auth", "/api/client-error", "/api/health", "/api/unsubscribe"];

// The MCP server and its metadata, for a person's own AI agent. Neither has a session: the server
// checks an access token itself (lib/mcp/http.ts) and the metadata is public. Matched whole, because
// a prefix would also open any later route that begins with one of them.
const ALLOW_EXACT = new Set(["/mcp", "/.well-known/oauth-protected-resource"]);

/** Gate every request on a valid Cognito id-token cookie. */
export async function middlewareAuth(request: NextRequest): Promise<NextResponse | undefined> {
  const { pathname, search } = request.nextUrl;
  const isPublic = ALLOW_EXACT.has(pathname) || ALLOW_PREFIXES.some((p) => pathname.startsWith(p));

  // The sign-in WAF-bypass backstop. A Server Action is routed by its Next-Action header, not its
  // path, and Next forwards an action POSTed to a non-owning public page to the page that owns it,
  // so the edge WAF (which is path-scoped) never sees the attacker's path. This routing is a
  // property of this Next version, not a security invariant; it is covered by tests. The proxy is
  // the one place the attacker's real IP and the sign-in signature
  // coincide: the first request, before the forward. Scoped to public pages (the bypass surface),
  // POST, and a next-action header. It deliberately does NOT exempt authenticated callers: a
  // logged-in attacker could otherwise attach their own valid session to a credential-stuffing run
  // and dodge the limiter. The Regenerate / Run-now polls are out of scope by PATH, not by auth:
  // they live on gated (app) routes, which are not public, so the guard never reaches them. A
  // header-less POST cannot bypass this by reaching sign-in another way: without a next-action
  // header Next does not forward the action, so it 404s on the public page's own module map.
  if (isPublic && request.method === "POST" && request.headers.get("next-action")) {
    const { allowed } = await recordSigninAttempt(request.headers);
    if (!allowed) return tooManyRequestsResponse();
  }

  if (isPublic) return undefined;

  const token = request.cookies.get(ID_TOKEN_COOKIE)?.value;
  if (token) {
    try {
      await verifyIdToken(token);
      return undefined; // valid → allow
    } catch {
      // fall through (expired/invalid) — try refresh below before forcing login
    }
  }

  // Expired/absent id token but a refresh token present → attempt a silent refresh
  // (the /api/auth/refresh route re-issues cookies, or bounces to /login on failure).
  const url = request.nextUrl.clone();
  if (request.cookies.get(REFRESH_TOKEN_COOKIE)?.value) {
    url.pathname = "/api/auth/refresh";
  } else {
    url.pathname = "/login";
  }
  // The blocked request's OWN query string is dropped from the redirect target and carried inside
  // `next` instead. Cloning kept it on the /login URL, where it meant nothing and would now also
  // duplicate every param. Both consumers re-validate `next` through safeNext before redirecting.
  url.search = "";
  // pathname + search, not pathname alone: an unauthenticated deep link used to arrive post-login
  // stripped of its scope, so /findings?practice=<id>&showSuppressed=1 (the best-practice
  // checklist's own evidence link) landed a signed-out colleague on the unscoped findings page.
  url.searchParams.set("next", `${pathname}${search}`);
  return NextResponse.redirect(url);
}
