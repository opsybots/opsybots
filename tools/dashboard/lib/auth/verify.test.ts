// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, beforeAll } from "vitest";
import { SignJWT, exportJWK, generateKeyPair, type CryptoKey } from "jose";
import { userFacingErrorMessage } from "./user-facing-error";
import { EMAIL_NOT_VERIFIED_MESSAGE, verifyIdTokenWith } from "./verify";

const POOL = "us-east-1_TESTPOOL";
const REGION = "us-east-1";
const CLIENT = "client123";
const ISS = `https://cognito-idp.${REGION}.amazonaws.com/${POOL}`;

let priv: CryptoKey;
let jwks: { keys: unknown[] };

async function token(claims: Record<string, unknown>, exp = "5m") {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: "k1" })
    .setIssuer(ISS)
    .setAudience(CLIENT)
    .setIssuedAt()
    .setExpirationTime(exp)
    .sign(priv);
}

beforeAll(async () => {
  const kp = await generateKeyPair("RS256");
  priv = kp.privateKey;
  const pub = await exportJWK(kp.publicKey);
  jwks = { keys: [{ ...pub, kid: "k1", use: "sig", alg: "RS256" }] };
});

describe("verifyIdTokenWith", () => {
  const cfg = { issuer: ISS, audience: CLIENT, jwksKeys: () => jwks };

  it("accepts a valid id token and returns sub + email", async () => {
    const t = await token({ sub: "u-1", email: "a@x.com", token_use: "id", email_verified: true });
    expect(await verifyIdTokenWith(t, cfg)).toEqual({ sub: "u-1", email: "a@x.com" });
  });

  it("rejects a token whose email is not verified", async () => {
    // The spoofing vector: a user who mutates their email to another identity's address gets
    // email_verified=false until re-verification, so an email-keyed authz must refuse it (#171).
    const t = await token({ sub: "u-1", email: "a@x.com", token_use: "id", email_verified: false });
    await expect(verifyIdTokenWith(t, cfg)).rejects.toThrow(/verif/i);
  });

  it("says why in words the login page may show", async () => {
    const t = await token({ sub: "u-1", email: "a@x.com", token_use: "id", email_verified: false });
    const err: unknown = await verifyIdTokenWith(t, cfg).catch((e: unknown) => e);
    expect(userFacingErrorMessage(err, "fallback")).toBe(EMAIL_NOT_VERIFIED_MESSAGE);
  });

  it("rejects a token missing the email_verified claim", async () => {
    const t = await token({ sub: "u-1", email: "a@x.com", token_use: "id" });
    await expect(verifyIdTokenWith(t, cfg)).rejects.toThrow(/verif/i);
  });

  it('rejects email_verified as the string "true" (must be boolean true)', async () => {
    const t = await token({ sub: "u-1", email: "a@x.com", token_use: "id", email_verified: "true" });
    await expect(verifyIdTokenWith(t, cfg)).rejects.toThrow(/verif/i);
  });

  it("rejects an access token (token_use != id)", async () => {
    const t = await token({ sub: "u-1", email: "a@x.com", token_use: "access" });
    await expect(verifyIdTokenWith(t, cfg)).rejects.toThrow(/token_use/);
  });

  it("rejects a wrong audience", async () => {
    const t = await new SignJWT({ sub: "u-1", email: "a@x.com", token_use: "id" })
      .setProtectedHeader({ alg: "RS256", kid: "k1" })
      .setIssuer(ISS)
      .setAudience("someone-else")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(priv);
    await expect(verifyIdTokenWith(t, cfg)).rejects.toThrow();
  });

  it("rejects a token signed another way than Cognito signs, even with a key it trusts", async () => {
    const kp = await generateKeyPair("PS256");
    const keys = [{ ...(await exportJWK(kp.publicKey)), kid: "k2", use: "sig", alg: "PS256" }];
    const t = await new SignJWT({ sub: "u-1", email: "a@x.com", token_use: "id", email_verified: true })
      .setProtectedHeader({ alg: "PS256", kid: "k2" })
      .setIssuer(ISS)
      .setAudience(CLIENT)
      .setExpirationTime("5m")
      .sign(kp.privateKey);
    await expect(verifyIdTokenWith(t, { ...cfg, jwksKeys: () => ({ keys }) })).rejects.toThrow(/alg/);
  });

  it("rejects a token that never expires", async () => {
    const t = await new SignJWT({ sub: "u-1", email: "a@x.com", token_use: "id", email_verified: true })
      .setProtectedHeader({ alg: "RS256", kid: "k1" })
      .setIssuer(ISS)
      .setAudience(CLIENT)
      .sign(priv);
    await expect(verifyIdTokenWith(t, cfg)).rejects.toThrow(/exp/);
  });

  it("rejects an expired token", async () => {
    const t = await token({ sub: "u-1", email: "a@x.com", token_use: "id" }, "-1s");
    await expect(verifyIdTokenWith(t, cfg)).rejects.toThrow();
  });

  it("rejects a token signed by a different key", async () => {
    const { privateKey: otherPriv } = await generateKeyPair("RS256");
    const t = await new SignJWT({ sub: "u-1", email: "a@x.com", token_use: "id" })
      .setProtectedHeader({ alg: "RS256", kid: "k1" })
      .setIssuer(ISS)
      .setAudience(CLIENT)
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(otherPriv);
    await expect(verifyIdTokenWith(t, cfg)).rejects.toThrow();
  });
});
