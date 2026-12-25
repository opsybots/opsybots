// SPDX-License-Identifier: Apache-2.0
import { NextResponse, type NextRequest } from "next/server";
import { globalSignOut, revokeRefreshToken } from "@/lib/auth/cognito";
import { clearAuthCookies } from "@/lib/auth/cookies";
import { ACCESS_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE } from "@/lib/auth/cookie-names";
import { authRedirectBase } from "@/lib/auth/redirect-base";
import { agentAccess } from "@/lib/mcp/config";
import { appUrl } from "@/lib/app-url";

export async function POST(request: NextRequest) {
  // With agent access on, the person's agents hold sign-ins of their own. Revoking this browser's
  // refresh token ends only this sign-in; globalSignOut would end every one of them, the agents'
  // included. With it off there are no agents, so the global sign-out stays.
  const agentsOn = agentAccess() !== null;
  const token = request.cookies.get(agentsOn ? REFRESH_TOKEN_COOKIE : ACCESS_TOKEN_COOKIE)?.value;
  if (token) {
    try {
      await (agentsOn ? revokeRefreshToken(token) : globalSignOut(token));
    } catch {
      // best-effort; clear cookies regardless
    }
  }
  await clearAuthCookies();
  // Joined with appUrl, so the customer build keeps /app (customer-edition C spec 4.6 B).
  return NextResponse.redirect(appUrl("/login", authRedirectBase(request)));
}
