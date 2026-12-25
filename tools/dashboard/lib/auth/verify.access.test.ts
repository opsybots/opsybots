// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, beforeAll } from "vitest";
import { SignJWT, exportJWK, generateKeyPair, type CryptoKey } from "jose";
import { verifyAccessTokenWith } from "./verify";

const ISS = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TESTPOOL";
const MCP = "https://abc123.execute-api.us-east-1.amazonaws.com/app/mcp";
const SCOPE = `${MCP}/findings.read`;

let priv: CryptoKey;
let other: CryptoKey;
let jwks: { keys: unknown[] };

const good = { sub: "u-1", client_id: "apps1", token_use: "access", scope: SCOPE };

async function token(
  claims: Record<string, unknown>,
  o: { aud?: string | null; iss?: string; exp?: string | number; key?: CryptoKey } = {},
) {
  const jwt = new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: "k1" })
    .setIssuer(o.iss ?? ISS)
    .setIssuedAt()
    .setExpirationTime(o.exp ?? "5m");
  if (o.aud !== null) jwt.setAudience(o.aud ?? MCP);
  return jwt.sign(o.key ?? priv);
}

beforeAll(async () => {
  const kp = await generateKeyPair("RS256");
  priv = kp.privateKey;
  other = (await generateKeyPair("RS256")).privateKey;
  const pub = await exportJWK(kp.publicKey);
  jwks = { keys: [{ ...pub, kid: "k1", use: "sig", alg: "RS256" }] };
});

describe("verifyAccessTokenWith", () => {
  const cfg = { issuer: ISS, audience: MCP, scope: SCOPE, jwksKeys: () => jwks };
  const rejects = async (t: string) => expect(verifyAccessTokenWith(t, cfg)).rejects.toThrow();
  const CLAIM = { code: "ERR_JWT_CLAIM_VALIDATION_FAILED" };
  const rejectsClaim = async (t: string, claim: string) =>
    expect(verifyAccessTokenWith(t, cfg)).rejects.toMatchObject({ ...CLAIM, claim });

  it("accepts a valid access token and returns sub + clientId", async () => {
    expect(await verifyAccessTokenWith(await token(good), cfg)).toEqual({
      sub: "u-1",
      clientId: "apps1",
    });
  });

  it("returns an app's own address as the client id", async () => {
    const id = "https://claude.ai/oauth/claude-code-client-metadata";
    const out = await verifyAccessTokenWith(await token({ ...good, client_id: id }), cfg);
    expect(out.clientId).toBe(id);
  });

  it("accepts the scope among others", async () => {
    await expect(
      verifyAccessTokenWith(await token({ ...good, scope: `openid ${SCOPE}` }), cfg),
    ).resolves.toEqual({ sub: "u-1", clientId: "apps1" });
  });

  it("rejects another audience", async () => rejects(await token(good, { aud: "https://x/app/mcp" })));
  it("rejects no audience", async () => rejects(await token(good, { aud: null })));
  it("rejects another issuer", async () => rejects(await token(good, { iss: "https://evil/x" })));
  it("rejects an expired token", async () =>
    rejects(await token(good, { exp: Math.floor(Date.now() / 1000) - 60 })));
  it("rejects an id token", async () =>
    rejectsClaim(await token({ ...good, token_use: "id" }), "token_use"));
  it("rejects no scope", async () => {
    const { scope: _s, ...noScope } = good;
    await rejectsClaim(await token(noScope), "scope");
  });
  it("rejects a longer scope name", async () =>
    rejectsClaim(await token({ ...good, scope: SCOPE + ".write" }), "scope"));
  it("rejects an empty sub", async () =>
    rejectsClaim(await token({ ...good, sub: "" }), "sub"));
  it("rejects a missing client_id", async () => {
    const { client_id: _c, ...noClient } = good;
    await rejectsClaim(await token(noClient), "client_id");
  });
  it("rejects a token with no exp", async () => {
    const t = await new SignJWT(good)
      .setProtectedHeader({ alg: "RS256", kid: "k1" })
      .setIssuer(ISS)
      .setAudience(MCP)
      .setIssuedAt()
      .sign(priv);
    await rejects(t);
  });
  it("rejects a non-RS256 token against a key that declares no alg", async () => {
    const ps = await generateKeyPair("PS256");
    const pub = await exportJWK(ps.publicKey);
    const noAlg = { keys: [{ ...pub, kid: "k1", use: "sig" }] };
    const t = await new SignJWT(good)
      .setProtectedHeader({ alg: "PS256", kid: "k1" })
      .setIssuer(ISS)
      .setAudience(MCP)
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(ps.privateKey);
    await expect(verifyAccessTokenWith(t, { ...cfg, jwksKeys: () => noAlg })).rejects.toThrow();
  });
  it("rejects a token signed by another key", async () => rejects(await token(good, { key: other })));
});
