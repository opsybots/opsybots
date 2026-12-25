// SPDX-License-Identifier: Apache-2.0
import { NextResponse, type NextRequest } from "next/server";
import { middlewareAuth } from "@/lib/auth/middleware";

export async function proxy(request: NextRequest) {
  const res = await middlewareAuth(request);
  return res ?? NextResponse.next();
}

export const config = {
  // "/" first (customer-edition C spec 4.6 A). With basePath /app, Next compiles the second
  // pattern to a regexp that matches /app/ and /app/fleet but NOT /app, and every <Link href="/">
  // renders /app, so without "/" a signed-out session on Overview skipped this gate and landed on
  // /no-access instead of /login.
  // scripts/opennext-bundle.test.ts checks the compiled matchers on the artifact.
  matcher: ["/", "/((?!_next/static|_next/image|favicon.ico|brand/|login|api/auth).*)"],
};
