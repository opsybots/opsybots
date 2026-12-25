// SPDX-License-Identifier: Apache-2.0
import { NextResponse, type NextRequest } from "next/server";
import { getMembershipsRepo } from "@/lib/tenancy/memberships-repo";
import { authRedirectBase } from "@/lib/auth/redirect-base";
import { appUrl } from "@/lib/app-url";

export const dynamic = "force-dynamic";

/**
 * The ONE mutating unsubscribe endpoint, serving two callers (#188).
 *
 * 1. The confirmation page at /unsubscribe/[token] posts a plain HTML form here. That page used to
 *    perform the mutation during its own GET render, so corporate mail security gateways
 *    (SafeLinks/Defender, Mimecast, Barracuda, Proofpoint), which fetch every link in inbound mail,
 *    silently unsubscribed recipients. A mutation belongs behind a POST.
 * 2. RFC 8058 one-click. The weekly report carries List-Unsubscribe pointing here plus
 *    List-Unsubscribe-Post, so Gmail and Outlook render a native Unsubscribe control that POSTs
 *    `List-Unsubscribe=One-Click` directly, with no human ever seeing the page.
 *
 * A Next.js server action could not serve (2): server actions have their own wire protocol and
 * would reject a plain form-encoded body. Hence a route handler. It lives under /api/unsubscribe
 * rather than beside the page because Next forbids page.tsx and route.ts in one directory, and it
 * needs its own middleware ALLOW_PREFIXES entry since neither caller is authenticated.
 *
 * Unauthenticated by design: the token IS the credential. Holding it already implies receiving the
 * mail, and the only reachable effect is opting that one membership out of a marketing-class email,
 * which the recipient can undo in Settings.
 */
export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ token: string }> },
) {
  const { token } = await params;

  // A malformed token is reported as `false` by the repo rather than raising (unsubscribe_token is
  // a uuid column), and a repo failure must not surface as a stack trace on a public endpoint.
  // Either way the caller is answered normally: the browser lands on the page, which re-reads the
  // stored preference and says whether the link was valid.
  try {
    await getMembershipsRepo().setWeeklyEmailByToken(token);
  } catch (e) {
    console.error("[unsubscribe] failed", e);
  }

  // RFC 8058 says the one-click POST should be answered 2xx; a 3xx could read as a failure to a
  // mail client that does not follow redirects. Detect it by the body the RFC mandates.
  const body = await request.text().catch(() => "");
  if (new URLSearchParams(body).get("List-Unsubscribe") === "One-Click") {
    return new NextResponse("Unsubscribed", {
      status: 200,
      headers: { "content-type": "text/plain; charset=utf-8" },
    });
  }

  // Browser form submission: post-redirect-get, so a refresh does not re-submit. The base comes
  // from authRedirectBase: the request's own origin plus /app (customer-edition C spec 4.6 B,
  // decision 13), the host the browser used, not a configured one.
  return NextResponse.redirect(
    appUrl(`/unsubscribe/${encodeURIComponent(token)}`, authRedirectBase(request)),
    303,
  );
}
