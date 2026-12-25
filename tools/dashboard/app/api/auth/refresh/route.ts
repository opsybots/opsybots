// SPDX-License-Identifier: Apache-2.0
import { NextResponse, type NextRequest } from "next/server";
import { decodeJwt } from "jose";
import { refreshTokens } from "@/lib/auth/cognito";
import { setAuthCookies } from "@/lib/auth/cookies";
import { verifyIdToken } from "@/lib/auth/verify";
import { ID_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE } from "@/lib/auth/cookie-names";
import { authRedirectBase } from "@/lib/auth/redirect-base";
import { safeNext } from "@/lib/auth/safe-next";
import { appUrl } from "@/lib/app-url";

export async function GET(request: NextRequest) {
  // This endpoint is publicly reachable and `next` is attacker-controllable, so sanitize once,
  // through the SAME guard the login action uses. It was an inline copy of that regex, free to
  // drift from it, and it did not learn about control characters or the length cap when safeNext
  // did. See lib/auth/safe-next.ts.
  const next = safeNext(request.nextUrl.searchParams.get("next"));
  const refreshToken = request.cookies.get(REFRESH_TOKEN_COOKIE)?.value;
  const idToken = request.cookies.get(ID_TOKEN_COOKIE)?.value;
  // Joined with appUrl, never resolved with new URL(path, base), which drops the customer build's
  // /app (customer-edition C spec 4.6 B). searchParams.set percent-encodes `next` (the tests pin
  // `next=%2Ffindings%3Fseverity%3Dhigh`).
  const base = authRedirectBase(request);
  const loginUrl = new URL(appUrl("/login", base));
  loginUrl.searchParams.set("next", next);

  // This side-effecting GET is only ever reached via middleware's same-site redirect. Reject a
  // cross-site trigger (e.g. an <img>/navigation from another origin) so it can't be used to force
  // token rotation on someone else's session. A client too old to send the header is let through.
  if (request.headers.get("sec-fetch-site") === "cross-site") {
    return NextResponse.redirect(loginUrl);
  }

  if (!refreshToken || !idToken) return NextResponse.redirect(loginUrl);
  try {
    const username = decodeJwt(idToken)["cognito:username"] as string;
    if (!username) throw new Error("no cognito:username claim");
    const tokens = await refreshTokens(username, refreshToken);
    // The check every page makes. Saving a session the pages refuse would bring the browser straight
    // back here, round and round; the login page says what is wrong instead.
    await verifyIdToken(tokens.idToken);
    await setAuthCookies(tokens);
    return NextResponse.redirect(appUrl(next, base));
  } catch {
    return NextResponse.redirect(loginUrl);
  }
}
