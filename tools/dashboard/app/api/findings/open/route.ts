// SPDX-License-Identifier: Apache-2.0
import { NextResponse, type NextRequest } from "next/server";
import { appUrl } from "@/lib/app-url";
import { authRedirectBase } from "@/lib/auth/redirect-base";
import { findingsHrefForIds } from "@/lib/brief-actions";
import { findingFilterParams } from "@/lib/findings-filter-url";
import { selectLinkedAccount } from "@/lib/multiaccount/select-linked-account";

/**
 * Select an account, then open one finding on it. A signed-out visitor never gets here: the proxy
 * sends them to sign in and back to this link.
 */
export async function GET(request: NextRequest): Promise<Response> {
  const account = request.nextUrl.searchParams.get("account") ?? "";
  const finding = request.nextUrl.searchParams.get("finding") ?? "";
  if (!/^\d{12}$/.test(account) || finding === "") {
    return new NextResponse("This link is incomplete.", { status: 400 });
  }

  const answer = await selectLinkedAccount(request, account);
  if (answer) return answer;

  // The page hides an accepted finding unless asked. The list holds only this one, so always ask.
  const href = `${findingsHrefForIds([finding])}&${findingFilterParams({ showSuppressed: true })}`;
  return NextResponse.redirect(appUrl(href, authRedirectBase(request)));
}
