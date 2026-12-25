// SPDX-License-Identifier: Apache-2.0
import { isIP } from "node:net";
import v1 from "@opennextjs/aws/overrides/converters/aws-apigw-v1.js";
import type { Converter } from "@opennextjs/aws/types/overrides.js";
import { API_GATEWAY_BASE_PATH, CLIENT_IP_HEADER } from "../lib/front-door";
import { serializePath } from "./serialize-path";

/**
 * The customer edition's converter (customer-edition C spec 4.3), OpenNext override name
 * "opsybots-apigw-v1". It runs in the OpenNext layer, before Next, compiled by OpenNext's own
 * esbuild from open-next.api-gateway.config.ts, so it must never call basePath or appPath from
 * lib/front-door.ts. It imports only two constants from it.
 *
 * It cleans API Gateway's REST (payload 1.0) event, then hands it to OpenNext's own aws-apigw-v1:
 *
 * 1. Drops every header a client could forge to be trusted: our client-IP header, X-Forwarded-Host
 *    (Next's Server Actions origin check and OpenNext's URL building prefer it over Host), every
 *    cloudfront-* header (no CloudFront here, so any such header came from the client), x-isr
 *    plus x-prerender-revalidate*, with which OpenNext skips the auth gate when the latter equals
 *    the build's preview-mode id, which every holder of the artifact can read (spec 2.4 item 13),
 *    and x-action-forwarded, Next's own internal marker for a self-fetched Server Action: a client
 *    must not be able to set it, or it could suppress Next's forward-loop handling and mis-route an
 *    action.
 * 2. Takes Host from requestContext.domainName, the host API Gateway routed on.
 * 3. Writes the TCP source IP API Gateway saw into CLIENT_IP_HEADER, when it is a valid address.
 * 4. Rebuilds Cookie: v1 joins split fields with "," and then overwrites them with the single-value
 *    map, which holds only the last field (spec 2.4 item 3). Joined here with "; ", keeping only the
 *    FIRST cookie of each name: browsers send the longer path first (RFC 6265 5.4) and Next keeps
 *    the last duplicate, so without this a stale same-named cookie at Path=/ would shadow the
 *    dashboard's own at Path=/app (spec finding 30).
 * 5. Routes on requestContext.path, which keeps the stage or the base path mapping ("/app/fleet").
 * 6. Trims one trailing slash from the stage root, or OpenNext's 308 for a trailing slash would
 *    send "/app" to itself forever (spec 2.4 item 10).
 * 7. Serializes the path the WHATWG way, resolving dot segments, so the proxy's matcher, OpenNext's
 *    route match and the renderer all see one path (spec 2.4 item 15). A path whose dot segments
 *    climb out of /app ("/app/%2e%2e/appfleet" becomes "/appfleet", which the proxy's matcher skips
 *    while OpenNext's route match, with its optional "/" after the base path, still finds /fleet)
 *    is routed to /app/404 instead.
 */

type HeaderMap = Record<string, string | undefined | null> | null | undefined;
type MultiHeaderMap = Record<string, (string | undefined | null)[] | undefined | null> | null | undefined;

/** The parts of API Gateway's REST (payload 1.0) proxy event this reads. */
export interface ApiGatewayRestEvent {
  path?: string;
  httpMethod?: string;
  headers?: HeaderMap;
  multiValueHeaders?: MultiHeaderMap;
  body?: string | null;
  isBase64Encoded?: boolean;
  requestContext?: {
    path?: string;
    domainName?: string;
    identity?: { sourceIp?: string } | null;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

/** Step 1: headers no client may set behind this front door. */
function isForged(lowerName: string): boolean {
  return (
    lowerName === CLIENT_IP_HEADER ||
    lowerName === "x-forwarded-host" ||
    lowerName.startsWith("cloudfront-") ||
    lowerName === "x-isr" ||
    lowerName.startsWith("x-prerender-revalidate") ||
    lowerName === "x-action-forwarded"
  );
}

/** Headers this converter writes itself (steps 2 to 4), so every client copy is dropped first. */
const REWRITTEN = new Set(["host", "cookie", CLIENT_IP_HEADER]);

function clean<T>(map: Record<string, T | undefined | null> | null | undefined): Record<string, T> {
  const out: Record<string, T> = {};
  for (const [name, value] of Object.entries(map ?? {})) {
    if (value === undefined || value === null) continue;
    const lower = name.toLowerCase();
    if (isForged(lower) || REWRITTEN.has(lower)) continue;
    out[name] = value;
  }
  return out;
}

/** Every value of a header, across both maps and any case: multiValueHeaders first, since it
 *  holds every field, and the single-value map only when the other has none. */
function valuesOf(event: ApiGatewayRestEvent, lowerName: string): string[] {
  const multi: string[] = [];
  for (const [name, values] of Object.entries(event.multiValueHeaders ?? {})) {
    if (name.toLowerCase() !== lowerName || !values) continue;
    for (const v of values) if (typeof v === "string" && v !== "") multi.push(v);
  }
  if (multi.length > 0) return multi;
  const single: string[] = [];
  for (const [name, value] of Object.entries(event.headers ?? {})) {
    if (name.toLowerCase() === lowerName && typeof value === "string" && value !== "") single.push(value);
  }
  return single;
}

/** Steps 5 to 7: the path OpenNext routes on. Step 7 is serializePath (serialize-path.ts). */
function routedPath(event: ApiGatewayRestEvent): string {
  const fromApiGateway = event.requestContext?.path !== undefined;
  let path = event.requestContext?.path ?? event.path ?? "/";
  if (event.path === "/" && path.length > 1 && path.endsWith("/")) path = path.slice(0, -1);
  const out = serializePath(path);
  // A dot segment must not climb out of the stage or base path mapping API Gateway routed on.
  if (fromApiGateway && out !== API_GATEWAY_BASE_PATH && !out.startsWith(`${API_GATEWAY_BASE_PATH}/`)) {
    return `${API_GATEWAY_BASE_PATH}/404`;
  }
  return out;
}

/** Step 4: every cookie across the fields, the first of each name kept. */
function joinCookies(fields: string[]): string {
  const seen = new Set<string>();
  return fields
    .flatMap((field) => field.split(/;\s*/))
    .filter((pair) => {
      const eq = pair.indexOf("=");
      const name = (eq === -1 ? pair : pair.slice(0, eq)).trim();
      if (name === "" || seen.has(name)) return false;
      seen.add(name);
      return true;
    })
    .join("; ");
}

async function convertFrom(event: ApiGatewayRestEvent) {
  const headers: Record<string, string> = clean(event.headers);
  const multiValueHeaders: Record<string, (string | undefined | null)[]> = clean(event.multiValueHeaders);

  const host = event.requestContext?.domainName || valuesOf(event, "host")[0];
  if (host) {
    headers.host = host;
    multiValueHeaders.host = [host];
  }

  const sourceIp = event.requestContext?.identity?.sourceIp;
  if (typeof sourceIp === "string" && isIP(sourceIp) !== 0) {
    headers[CLIENT_IP_HEADER] = sourceIp;
    multiValueHeaders[CLIENT_IP_HEADER] = [sourceIp];
  }

  const cookie = joinCookies(valuesOf(event, "cookie"));
  if (cookie !== "") {
    headers.cookie = cookie;
    multiValueHeaders.cookie = [cookie];
  }

  // v1 reads requestContext.identity.sourceIp unconditionally; API Gateway always sends an
  // identity, so an empty one only keeps a malformed event from crashing before it is answered.
  const requestContext = { ...(event.requestContext ?? {}), identity: event.requestContext?.identity ?? {} };

  return v1.convertFrom({ ...event, path: routedPath(event), headers, multiValueHeaders, requestContext });
}

const converter: Converter = {
  name: "opsybots-apigw-v1",
  convertFrom,
  convertTo: v1.convertTo,
};

export default converter;
