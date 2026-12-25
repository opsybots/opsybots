// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { createMcpHandler } from "@modelcontextprotocol/server";
import { errors } from "jose";
import { clientIpFromHeaders } from "@/lib/auth/client-ip";
import { NoAccessError } from "@/lib/auth/errors";
import { verifyAccessTokenWith } from "@/lib/auth/verify";
import { logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import { resolveTenantWith, type TenantContext } from "@/lib/tenancy/current-tenant";
import { getDb, type TenancyDb } from "@/lib/tenancy/db";
import { agentAccess, type AgentAccess } from "./config";
import { logFailure, logRefusedLogin, logRefusedRequest } from "./record";
import { buildServer, SILENT } from "./server";

const NO_STORE = { "Cache-Control": "no-store" };

const refuse = (status: number, error: string, headers: Record<string, string> = {}): Response =>
  Response.json({ error }, { status, headers: { ...headers, ...NO_STORE } });

const off = (): Response => refuse(404, "Not found.");

/** One answer for every token problem, so it never says which. The header tells an app where to sign in. */
const signInFirst = (access: AgentAccess): Response =>
  refuse(401, "Sign in to OpsyBots first.", {
    "WWW-Authenticate": `Bearer resource_metadata="${access.metadataUrl}", scope="${access.scope}"`,
  });

/**
 * The token in `Authorization: Bearer <token>`, or null. This header is the only thing read: a
 * dashboard session cookie must never sign an agent in.
 */
function bearerToken(request: Request): string | null {
  return /^Bearer +(\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1] ?? null;
}

/**
 * jose's codes for a token that is wrong. Listed, because jose also throws its own errors when the
 * key set cannot be fetched or read, and a 401 for those would send a working agent to sign in again.
 */
const TOKEN_ERRORS: ReadonlySet<string> = new Set([
  errors.JWSInvalid.code,
  errors.JWTInvalid.code,
  errors.JWTExpired.code,
  errors.JWTClaimValidationFailed.code,
  errors.JWSSignatureVerificationFailed.code,
  errors.JOSEAlgNotAllowed.code,
  errors.JOSENotSupported.code,
  errors.JWKSNoMatchingKey.code,
  // A token that names no key, when the pool publishes more than one.
  errors.JWKSMultipleMatchingKeys.code,
]);

/** Far more than any call these tools take. */
const MAX_BODY_BYTES = 64 * 1024;

/**
 * The body as text, or null once it passes the limit, which ends the reading. What arrives is
 * counted, because a Content-Length can be missing or wrong.
 */
async function readBody(request: Request): Promise<string | null> {
  const reader = request.body?.getReader();
  if (!reader) return "";
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();
    bytes += value.byteLength;
    if (bytes > MAX_BODY_BYTES) return null;
    text += decoder.decode(value, { stream: true });
  }
}

/** The JSON in a body, or undefined when there is none. */
function parsed(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** POST /mcp. The order matters: nothing past the token check runs for a caller without a good one. */
export async function handleMcp(
  request: Request,
  deps: { jwksKeys?: () => { keys: unknown[] }; db?: TenancyDb } = {},
): Promise<Response> {
  const access = agentAccess();
  if (!access) return off();
  if (request.method !== "POST") return refuse(405, "This address only takes POST.", { Allow: "POST" });

  const token = bearerToken(request);
  if (token === null) return signInFirst(access);
  let login: { sub: string; clientId: string };
  try {
    login = await verifyAccessTokenWith(token, {
      issuer: access.issuer,
      audience: access.url,
      scope: access.scope,
      jwksKeys: deps.jwksKeys,
    });
  } catch (error) {
    if (error instanceof errors.JOSEError && TOKEN_ERRORS.has(error.code)) {
      logOpsInfo(OPS_EVENTS.agentTokenRefused, { code: error.code });
      return signInFirst(access);
    }
    logFailure(null, error);
    return refuse(503, "OpsyBots could not check this sign-in. Try again in a minute.");
  }

  // Looked up on every request, so removing a member or narrowing their accounts applies at once.
  let tenant: TenantContext;
  try {
    tenant = await resolveTenantWith(deps.db ?? getDb(), login.sub);
  } catch (error) {
    if (error instanceof NoAccessError) {
      logRefusedLogin(login);
      return refuse(403, "This login no longer has access to OpsyBots.");
    }
    logFailure(null, error);
    return refuse(503, "OpsyBots could not check this login. Try again in a minute.");
  }

  let text: string | null;
  try {
    text = await readBody(request);
  } catch (error) {
    // Ours: the deployed function has the whole body before this runs.
    logFailure(null, error);
    return refuse(503, "OpsyBots could not read this request. Try again in a minute.");
  }
  if (text === null) return refuse(413, "That request is too large.");
  const body = parsed(text);
  // The package would run a batch's calls all at once, up to 100 of them, for one counted request.
  if (Array.isArray(body)) return refuse(400, "Send one request at a time.");

  const { ip } = clientIpFromHeaders(request.headers);
  const caller = { tenant, clientId: login.clientId, sourceIp: ip === "unknown" ? null : ip };
  const reported: unknown[] = [];
  const handler = createMcpHandler(() => buildServer(caller, access, deps.db), {
    logger: SILENT,
    onerror: (error) => reported.push(error),
  });
  const response = await (body === undefined
    ? // No JSON, so the package writes the refusal. It gets an empty body and never the text: it
      // would decode that again, and could find an array in what did not parse here.
      handler.fetch(new Request(request.url, { method: "POST", headers: request.headers, body: "" }))
    : handler.fetch(request, { parsedBody: body }));
  // The package reports a client's mistake and its own fault the same way. Only the status tells.
  for (const error of reported) {
    if (response.status >= 500) logFailure(null, error);
    else logRefusedRequest(error);
  }
  response.headers.set("Cache-Control", NO_STORE["Cache-Control"]);
  return response;
}

/** The public metadata an app reads to find out where to sign in (RFC 9728). */
export function handleMetadata(request: Request): Response {
  const access = agentAccess();
  if (!access) return off();
  if (request.method !== "GET" && request.method !== "HEAD") {
    return refuse(405, "This address only takes GET.", { Allow: "GET, HEAD" });
  }
  return Response.json(
    {
      resource: access.url,
      authorization_servers: [access.issuer],
      scopes_supported: [access.scope],
      bearer_methods_supported: ["header"],
    },
    { headers: NO_STORE },
  );
}
