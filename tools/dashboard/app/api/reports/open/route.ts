// SPDX-License-Identifier: Apache-2.0
import { NextResponse, type NextRequest } from "next/server";
import { appUrl } from "@/lib/app-url";
import { authRedirectBase } from "@/lib/auth/redirect-base";
import { selectLinkedAccount } from "@/lib/multiaccount/select-linked-account";

/**
 * Select an account, then open one of its weekly reports. A signed-out visitor never gets here: the
 * proxy sends them to sign in and back to this link.
 */
export async function GET(request: NextRequest): Promise<Response> {
  const account = request.nextUrl.searchParams.get("account") ?? "";
  const week = request.nextUrl.searchParams.get("week") ?? "";
  if (!/^\d{12}$/.test(account) || !/^\d{4}-\d{2}-\d{2}$/.test(week)) {
    return new NextResponse("This link is incomplete.", { status: 400 });
  }

  const answer = await selectLinkedAccount(request, account);
  if (answer) return answer;
  return NextResponse.redirect(appUrl(`/reports/${week}`, authRedirectBase(request)));
}
