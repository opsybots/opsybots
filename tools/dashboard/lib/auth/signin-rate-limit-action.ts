// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { headers } from "next/headers";
import { getDb } from "@/lib/tenancy/db";
import { clientIpFromHeaders } from "@/lib/auth/client-ip";
import { logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import { checkAndRecordSignin, SIGNIN_RATE_LIMIT } from "./signin-rate-limit";

/**
 * The in-action secondary, run at the start of each sign-in entry action. It counts EVERY
 * execution, forwarded or not, and must not trust a client-supplied header to opt out:
 *
 * - On the DIRECT path (a browser POST to /login, which the proxy does not run on) the client IP
 *   is the attacker's, so this is a per-attacker limit.
 * - On a FORWARDED path (Next's self-fetch, when a sign-in action was POSTed to a page that does
 *   not own it) the client IP is the function's own egress, so this is a global backstop. That is
 *   correct, not a bug: no legitimate sign-in is ever forwarded (actions are co-located with their
 *   pages), so only attack traffic ever lands in the egress bucket. An earlier version skipped a
 *   request carrying `x-action-forwarded`; a client can forge that header, which let an
 *   authenticated attacker forward a sign-in to a gated path and run unthrottled. A double count on
 *   the forwarded path is far safer than that bypass.
 *
 * It lives in its own module, not in signin-rate-limit.ts, because it imports next/headers, which
 * is request-scoped: the proxy (lib/auth/middleware.ts) imports signin-rate-limit.ts, and that
 * module must stay free of next/headers so the middleware bundle does not pull it in.
 */
export async function enforceSigninActionLimit(): Promise<{ allowed: boolean }> {
  const h = await headers();
  const { ip, source } = clientIpFromHeaders(h);
  if (source === "unknown") {
    logOpsInfo(OPS_EVENTS.signinIpUnresolved);
    return { allowed: true };
  }
  return checkAndRecordSignin(getDb(), ip, new Date(), SIGNIN_RATE_LIMIT);
}
