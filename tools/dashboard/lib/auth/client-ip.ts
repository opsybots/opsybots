// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { isIP } from "node:net";
import { CLIENT_IP_HEADER } from "@/lib/front-door";

/**
 * Where the client IP came from. ONE source (customer-edition C spec 4.5): `x-opsybots-client-ip`,
 * which opennext/apigw-converter.ts writes from API Gateway's requestContext.identity.sourceIp after
 * dropping every client copy. X-Forwarded-For is never read: API Gateway appends the real address to
 * a client-supplied one rather than replacing it (spike T5), and the hop-count fallback that once
 * read it was deleted for the same reason.
 */
export type ClientIpSource = "api-gateway" | "unknown";

/**
 * The client IP for rate limiting and audit (coarse, NOT authorization), and where it came from: the
 * converter's header only, valid only as a bare address.
 *
 * A missing or malformed value returns `"unknown"`, and each caller decides what that means: the
 * sign-in limiter logs `signin_ip_unresolved` and allows the attempt, and the audit context
 * (lib/audit/context.ts) stores NULL. This function writes no marker of its own.
 */
export function clientIpFromHeaders(h: Pick<Headers, "get">): { ip: string; source: ClientIpSource } {
  const value = h.get(CLIENT_IP_HEADER)?.trim() ?? "";
  if (value !== "" && isIP(value) !== 0) return { ip: value, source: "api-gateway" };
  return { ip: "unknown", source: "unknown" };
}
