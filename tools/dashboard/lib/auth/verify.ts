// SPDX-License-Identifier: Apache-2.0
import {
  jwtVerify,
  createLocalJWKSet,
  createRemoteJWKSet,
  errors,
  type JWTPayload,
  type RemoteJWKSetOptions,
} from "jose";
import { UserFacingError } from "./user-facing-error";

export interface VerifiedSession {
  sub: string;
  email: string;
}

/** What the login page says to a person Cognito signed in but the dashboard refuses. */
export const EMAIL_NOT_VERIFIED_MESSAGE =
  "This email address isn't verified, so the dashboard can't sign you in. " +
  "Ask the person who runs this dashboard to mark it as verified in Amazon Cognito.";

interface VerifyConfig {
  issuer: string;
  audience: string;
  /** Returns a JWKS object (used by tests). When omitted, the remote pool JWKS is used. */
  jwksKeys?: () => { keys: unknown[] };
}

function cognitoConfig(): { issuer: string; audience: string } {
  const region = process.env.COGNITO_REGION;
  const poolId = process.env.COGNITO_USER_POOL_ID;
  const clientId = process.env.COGNITO_CLIENT_ID;
  if (!region || !poolId || !clientId) {
    throw new Error("COGNITO_REGION / COGNITO_USER_POOL_ID / COGNITO_CLIENT_ID are required");
  }
  return { issuer: cognitoIssuer(region, poolId), audience: clientId };
}

/** The pool's issuer address, the one place it is spelled. */
export function cognitoIssuer(region: string, poolId: string): string {
  return `https://cognito-idp.${region}.amazonaws.com/${poolId}`;
}

/**
 * Bounds on the pool JWKS fetch (#430). jose defaults these and we inherited them, so the gate
 * that runs on EVERY request depended on two numbers nobody here had chosen and no test asserted.
 * Both are set explicitly now, so a future jose cannot move them silently. The values match jose
 * 6's defaults, making this a pinning change and not a behaviour change.
 *
 * `timeoutDuration` is the one that matters. Note this is not currently a hang: both callers of
 * verifyIdToken CATCH (`middlewareAuth` falls through to /api/auth/refresh or /login,
 * `getSessionWith` returns null), so a breach bounces the user toward login after the timeout
 * rather than stalling. It stays that way only while this is finite: disabled or raised a long
 * way, nothing in the app bounds it, and the only remaining limits are the API Gateway integration
 * timeout and the web function's own timeout (60 s each in the install template), which is the
 * wrong layer to depend on. That is the #336 shape. 5s is comfortably inside both and long enough
 * that a slow network does not log people out.
 *
 * `cacheMaxAge` is how long a fetched key set stays fresh, so it decides whether this costs one
 * fetch per instance per 10 minutes or one per request. Cognito rotates signing keys rarely.
 *
 * `cooldownDuration` is deliberately left at jose's default: it governs the refetch after an
 * unknown kid, i.e. a key rotation, and we have no opinion there that the library lacks.
 *
 * `satisfies` rather than a bare object: jose IGNORES an unknown option key silently, so a typo
 * would read as "bounded" while inheriting the default it was meant to replace. This turns that
 * into a compile error, which no runtime test can do (a test asserting the value we passed passes
 * happily under the wrong key).
 */
export const JWKS_FETCH_BOUNDS = {
  timeoutDuration: 5_000,
  cacheMaxAge: 600_000,
} satisfies RemoteJWKSetOptions;

// Cached remote JWKS per issuer (createRemoteJWKSet memoises HTTP fetches).
const _remoteCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
function remoteJwks(issuer: string) {
  const url = `${issuer}/.well-known/jwks.json`;
  if (!_remoteCache.has(url)) {
    _remoteCache.set(url, createRemoteJWKSet(new URL(url), { ...JWKS_FETCH_BOUNDS }));
  }
  return _remoteCache.get(url)!;
}

function keySetFor(cfg: { issuer: string; jwksKeys?: () => { keys: unknown[] } }) {
  return cfg.jwksKeys
    ? createLocalJWKSet(cfg.jwksKeys() as Parameters<typeof createLocalJWKSet>[0])
    : remoteJwks(cfg.issuer);
}

/** Testable core: verify against an explicit config (issuer/audience/JWKS). */
export async function verifyIdTokenWith(token: string, cfg: VerifyConfig): Promise<VerifiedSession> {
  const keySet = keySetFor(cfg);
  const { payload } = await jwtVerify(token, keySet, {
    issuer: cfg.issuer,
    audience: cfg.audience,
    algorithms: ["RS256"],
    requiredClaims: ["exp"],
  });
  return assertIdClaims(payload);
}

function assertIdClaims(
  payload: JWTPayload & { email?: string; email_verified?: unknown; token_use?: string },
): VerifiedSession {
  if (payload.token_use !== "id") throw new Error(`expected token_use=id, got ${payload.token_use}`);
  // Reject missing OR empty sub/email — both are required identity claims.
  if (typeof payload.sub !== "string" || !payload.sub || typeof payload.email !== "string" || !payload.email) {
    throw new Error("id token missing sub/email");
  }
  // email_verified must be boolean true. Authorization keys on the email claim (tenant
  // membership), and updating one's email via UpdateUserAttributes flips
  // email_verified to false until re-verification, so an unverified email claim is exactly the
  // shape of an identity-spoofing attempt and must be refused (#171). Every legitimate signed-in
  // user is verified: AdminCreateUser sets it true.
  if (payload.email_verified !== true) {
    throw new UserFacingError(EMAIL_NOT_VERIFIED_MESSAGE);
  }
  return { sub: payload.sub, email: payload.email };
}

interface AccessVerifyConfig {
  issuer: string;
  /** The MCP URL: a real access token carries it as a single string `aud`. */
  audience: string;
  scope: string;
  jwksKeys?: () => { keys: unknown[] };
}

/**
 * Verify a Cognito ACCESS token for the MCP route. API Gateway checks tokens too, but an odd URL
 * spelling can skip that check, so the function re-checks here. `client_id` is not compared with
 * a fixed list: an app on the accepted list uses its own address as its client id.
 */
export async function verifyAccessTokenWith(
  token: string,
  cfg: AccessVerifyConfig,
): Promise<{ sub: string; clientId: string }> {
  const keySet = keySetFor(cfg);
  const { payload } = await jwtVerify(token, keySet, {
    issuer: cfg.issuer,
    audience: cfg.audience,
    algorithms: ["RS256"],
    requiredClaims: ["exp"],
  });
  const claims = payload as JWTPayload & { token_use?: string; scope?: unknown; client_id?: unknown };
  const refusal = (message: string, claim: string) =>
    new errors.JWTClaimValidationFailed(message, payload, claim, "check_failed");
  if (claims.token_use !== "access") throw refusal("access token has the wrong token_use", "token_use");
  if (typeof claims.scope !== "string" || !claims.scope.split(" ").includes(cfg.scope)) {
    throw refusal("access token lacks the required scope", "scope");
  }
  if (typeof claims.sub !== "string" || !claims.sub) throw refusal("access token missing sub", "sub");
  if (typeof claims.client_id !== "string" || !claims.client_id) {
    throw refusal("access token missing client_id", "client_id");
  }
  return { sub: claims.sub, clientId: claims.client_id };
}

/** Production entrypoint: verify a Cognito id token against the pool JWKS from env. */
export async function verifyIdToken(token: string): Promise<VerifiedSession> {
  return verifyIdTokenWith(token, cognitoConfig());
}
