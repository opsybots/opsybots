// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { isIP } from "node:net";
import { NextResponse } from "next/server";
import { and, eq, gte } from "drizzle-orm";
import { getDb, type TenancyDb } from "@/lib/tenancy/db";
import { authAttempts } from "@/lib/tenancy/schema";
import { clientIpFromHeaders } from "@/lib/auth/client-ip";
import { logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";

/**
 * The per-IP bucket key for the limiter. IPv4 (and anything unexpected) is its own bucket; IPv6 is
 * bucketed by its /64 network. A single client typically controls a whole /64 or larger, so keying
 * on the full IPv6 address would let an attacker rotate addresses within their allocation for a
 * fresh bucket per request. AWS WAF aggregates IPv6 rate-based counts by /64, so this keeps the
 * edge and the app consistent. Only the limiter's bucket is coarsened; the audit log
 * (recordAuthEvent via clientIpFromHeaders) keeps the full address.
 */
export function bucketKeyForIp(ip: string): string {
  if (isIP(ip) !== 6) return ip;
  const addr = ip.split("%")[0] ?? ip; // drop any zone id
  const parts = addr.split("::");
  const head = parts[0] ?? "";
  const tail = parts[1];
  const headGroups = head === "" ? [] : head.split(":");
  const tailGroups = tail === undefined || tail === "" ? [] : tail.split(":");
  const fill = Math.max(0, 8 - headGroups.length - tailGroups.length);
  const groups = [...headGroups, ...Array(fill).fill("0"), ...tailGroups];
  const prefix = groups.slice(0, 4).map((g) => parseInt(g || "0", 16).toString(16));
  return `${prefix.join(":")}::/64`;
}

/** Per-IP sign-in limit: mirrors the WAF (100 per 5 minutes per source IP), so an install behaves
 *  the same whether or not the WAF is enabled. Cognito lockout stays the primary control; this is defense in depth. */
export const SIGNIN_RATE_LIMIT = { windowMs: 5 * 60 * 1000, max: 100 } as const;

/** How long auth_attempts rows are kept before the prune deletes them (lib/auth/signin-prune.ts).
 *  Kept far above SIGNIN_RATE_LIMIT.windowMs so a lagging prune can never narrow the throttle. A
 *  retention figure an install's own privacy policy may need to state. */
export const SIGNIN_LOG_RETENTION_DAYS = 90;

/**
 * Count this IP's attempts in the trailing window; if under `max`, record one and allow. A blocked
 * attempt is NOT recorded, so a blocked flood cannot extend its own window. Pure over an injected
 * db + now.
 */
export async function checkAndRecordSignin(
  db: TenancyDb,
  ip: string,
  now: Date,
  opts: { windowMs: number; max: number },
): Promise<{ allowed: boolean }> {
  const key = bucketKeyForIp(ip);
  const since = new Date(now.getTime() - opts.windowMs);
  const recent = await db
    .select({ id: authAttempts.id })
    .from(authAttempts)
    .where(and(eq(authAttempts.ip, key), gte(authAttempts.createdAt, since)));
  if (recent.length >= opts.max) return { allowed: false };
  await db.insert(authAttempts).values({ ip: key, createdAt: now });
  return { allowed: true };
}

/** The 429 the edge WAF also returns; the body and Retry-After are byte-identical on purpose. */
export function tooManyRequestsResponse(): NextResponse {
  return new NextResponse("Too many requests. Wait a few minutes and try again.", {
    status: 429,
    headers: { "content-type": "text/plain", "retry-after": "300" },
  });
}

/**
 * Record one sign-in attempt from the request's real client IP and say whether it is within the
 * limit. An unresolved IP (behind no trusted front door) is NOT limited, because bucketing every
 * unknown together would throttle honest users; it logs a marker and allows. The real IP is
 * correct here because the proxy runs on the FIRST request, before Next forwards the action.
 */
export async function recordSigninAttempt(
  headersLike: Pick<Headers, "get">,
): Promise<{ allowed: boolean }> {
  const { ip, source } = clientIpFromHeaders(headersLike);
  if (source === "unknown") {
    logOpsInfo(OPS_EVENTS.signinIpUnresolved);
    return { allowed: true };
  }
  return checkAndRecordSignin(getDb(), ip, new Date(), SIGNIN_RATE_LIMIT);
}
