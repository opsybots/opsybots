// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, beforeAll, beforeEach, afterEach, vi } from "vitest";
import { SignJWT, exportJWK, generateKeyPair, type CryptoKey } from "jose";

// The 8 cases in verify.test.ts all pass `jwksKeys`, so they drive createLocalJWKSet. This file
// covers the other branch: verifyIdToken -> cognitoConfig() -> remoteJwks() -> createRemoteJWKSet,
// which is what every gated request actually runs through (#423). jose 6 rewrote that function
// from node https.get onto fetch, so the global fetch is the seam. Nothing here asserts on jose's
// error strings; only that verification rejects.

const REGION = "us-east-1";
const POOL = "us-east-1_TESTPOOL";
const OTHER_POOL = "us-east-1_OTHERPOOL";
const CLIENT = "client123";

const issuerFor = (pool: string) => `https://cognito-idp.${REGION}.amazonaws.com/${pool}`;
const jwksUrlFor = (pool: string) => `${issuerFor(pool)}/.well-known/jwks.json`;

interface Signer {
  priv: CryptoKey;
  jwks: { keys: unknown[] };
}

async function signer(kid: string): Promise<Signer> {
  const { privateKey, publicKey } = await generateKeyPair("RS256");
  const pub = await exportJWK(publicKey);
  return { priv: privateKey, jwks: { keys: [{ ...pub, kid, use: "sig", alg: "RS256" }] } };
}

let pool: Signer;

beforeAll(async () => {
  pool = await signer("k1");
});

async function idToken(priv: CryptoKey, opts: { pool?: string; kid?: string } = {}) {
  return new SignJWT({ sub: "u-1", email: "a@x.com", token_use: "id", email_verified: true })
    .setProtectedHeader({ alg: "RS256", kid: opts.kid ?? "k1" })
    .setIssuer(issuerFor(opts.pool ?? POOL))
    .setAudience(CLIENT)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(priv);
}

const jwksResponse = (jwks: { keys: unknown[] }, status = 200) =>
  new Response(JSON.stringify(jwks), { status, headers: { "content-type": "application/json" } });

/**
 * Install a fetch stub over a URL -> Response routing table, returning the list of URLs actually
 * requested (redirect hops included).
 *
 * The stub HONOURS init.redirect, defaulting to "follow" exactly as fetch does when the option is
 * absent. That is load-bearing: a stub that simply never followed redirects would make the
 * redirect test below vacuous, because it would pass whether or not jose asked for "manual".
 */
function installFetch(routes: Record<string, () => Response>) {
  const requests: string[] = [];
  const impl = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    let url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    for (;;) {
      requests.push(url);
      const route = routes[url];
      if (!route) throw new Error(`unstubbed fetch: ${url}`);
      const res = route();
      const redirected = res.status >= 300 && res.status < 400 && res.headers.has("location");
      if (!redirected || (init?.redirect ?? "follow") !== "follow") return res;
      url = res.headers.get("location")!;
    }
  };
  vi.stubGlobal("fetch", vi.fn(impl));
  return requests;
}

function stubCognitoEnv(poolId = POOL) {
  vi.stubEnv("COGNITO_REGION", REGION);
  vi.stubEnv("COGNITO_USER_POOL_ID", poolId);
  vi.stubEnv("COGNITO_CLIENT_ID", CLIENT);
}

/** Fresh module instance, because _remoteCache is module-level state that would leak between cases. */
async function loadVerify() {
  return import("./verify");
}

describe("verifyIdToken against the remote pool JWKS", () => {
  beforeEach(() => {
    vi.resetModules();
    stubCognitoEnv();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it("verifies a real token end to end, env through fetch through jwtVerify", async () => {
    installFetch({ [jwksUrlFor(POOL)]: () => jwksResponse(pool.jwks) });
    const { verifyIdToken } = await loadVerify();
    await expect(verifyIdToken(await idToken(pool.priv))).resolves.toEqual({
      sub: "u-1",
      email: "a@x.com",
    });
  });

  it("fetches the pool's .well-known/jwks.json", async () => {
    // Spelled out rather than built from the helper: a typo in remoteJwks() fails closed in
    // production only, so the expected string has to be independent of the code under test.
    const requests = installFetch({ [jwksUrlFor(POOL)]: () => jwksResponse(pool.jwks) });
    const { verifyIdToken } = await loadVerify();
    await verifyIdToken(await idToken(pool.priv));
    expect(requests).toEqual([
      "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TESTPOOL/.well-known/jwks.json",
    ]);
  });

  it("fetches the JWKS once across many verifications, not once per request", async () => {
    // _remoteCache is what makes createRemoteJWKSet's own HTTP caching reachable. A refactor that
    // rebuilt the key set per call would hand back a fresh instance with an empty cache every
    // time and hammer the pool JWKS endpoint on every gated request. Counting fetches catches
    // that without reaching into the cache itself.
    const requests = installFetch({ [jwksUrlFor(POOL)]: () => jwksResponse(pool.jwks) });
    const { verifyIdToken } = await loadVerify();
    const token = await idToken(pool.priv);
    await verifyIdToken(token);
    await verifyIdToken(token);
    await verifyIdToken(token);
    expect(requests).toHaveLength(1);
  });

  it("keys the cache per issuer, so a second pool never verifies against the first pool's keys", async () => {
    const other = await signer("k2");
    const requests = installFetch({
      [jwksUrlFor(POOL)]: () => jwksResponse(pool.jwks),
      [jwksUrlFor(OTHER_POOL)]: () => jwksResponse(other.jwks),
    });
    const { verifyIdToken } = await loadVerify();
    await verifyIdToken(await idToken(pool.priv));

    stubCognitoEnv(OTHER_POOL);
    const crossPool = await idToken(other.priv, { pool: OTHER_POOL, kid: "k2" });
    await expect(verifyIdToken(crossPool)).resolves.toEqual({ sub: "u-1", email: "a@x.com" });
    expect(requests).toEqual([jwksUrlFor(POOL), jwksUrlFor(OTHER_POOL)]);
  });

  it("rejects a non-200 JWKS response even when its body is a usable key set", async () => {
    // The body is deliberately the real, matching JWKS, so the status check is the only thing
    // that can reject. An error-page body would have made this vacuous: it rejects on a JSON
    // parse failure instead, and keeps passing even if the status check is dropped entirely.
    installFetch({ [jwksUrlFor(POOL)]: () => jwksResponse(pool.jwks, 500) });
    const { verifyIdToken } = await loadVerify();
    await expect(verifyIdToken(await idToken(pool.priv))).rejects.toThrow();
  });

  it("does not follow a redirect away from the pool JWKS endpoint", async () => {
    // The attacker key reuses kid k1, so it is a drop-in substitute the moment the resolver is
    // walked off the pool's own origin. jose passes redirect: "manual"; if a future version
    // dropped it, the stub above would follow, the substituted key would verify, and this fails.
    const attacker = await signer("k1");
    const elsewhere = "https://attacker.example/.well-known/jwks.json";
    const requests = installFetch({
      [jwksUrlFor(POOL)]: () => new Response(null, { status: 302, headers: { location: elsewhere } }),
      [elsewhere]: () => jwksResponse(attacker.jwks),
    });
    const { verifyIdToken } = await loadVerify();
    await expect(verifyIdToken(await idToken(attacker.priv))).rejects.toThrow();
    expect(requests).toEqual([jwksUrlFor(POOL)]);
  });

  it("refuses to build an issuer out of incomplete Cognito env", async () => {
    // Without this, a missing pool id would silently produce .../undefined/.well-known/jwks.json.
    vi.stubEnv("COGNITO_USER_POOL_ID", undefined);
    const requests = installFetch({});
    const { verifyIdToken } = await loadVerify();
    await expect(verifyIdToken(await idToken(pool.priv))).rejects.toThrow(/COGNITO_/);
    expect(requests).toEqual([]);
  });
});

describe("verifyAccessTokenWith against the remote pool JWKS", () => {
  const MCP = "https://abc123.execute-api.us-east-1.amazonaws.com/app/mcp";
  const SCOPE = `${MCP}/findings.read`;

  beforeEach(() => vi.resetModules());
  afterEach(() => vi.unstubAllGlobals());

  async function accessToken() {
    return new SignJWT({ sub: "u-1", client_id: "apps1", token_use: "access", scope: SCOPE })
      .setProtectedHeader({ alg: "RS256", kid: "k1" })
      .setIssuer(issuerFor(POOL))
      .setAudience(MCP)
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(pool.priv);
  }

  it("verifies through fetch and the pool JWKS, fetching once across calls", async () => {
    const requests = installFetch({ [jwksUrlFor(POOL)]: () => jwksResponse(pool.jwks) });
    const { verifyAccessTokenWith } = await loadVerify();
    const cfg = { issuer: issuerFor(POOL), audience: MCP, scope: SCOPE };
    const t = await accessToken();
    await expect(verifyAccessTokenWith(t, cfg)).resolves.toEqual({ sub: "u-1", clientId: "apps1" });
    await verifyAccessTokenWith(t, cfg);
    expect(requests).toEqual([jwksUrlFor(POOL)]);
  });
});
