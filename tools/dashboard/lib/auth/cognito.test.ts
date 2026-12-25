// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import { createHmac } from "node:crypto";

const { send, getSecretMock } = vi.hoisted(() => ({ send: vi.fn(), getSecretMock: vi.fn() }));

// The SDK client is replaced so no test reaches Cognito. The command classes stay REAL (the real
// module is spread first), so a test reads the exact input signIn built; a wholesale factory would
// drop every export it does not list (repo gotcha).
vi.mock("@aws-sdk/client-cognito-identity-provider", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@aws-sdk/client-cognito-identity-provider")>()),
  CognitoIdentityProviderClient: vi.fn(function () {
    return { send: (...a: unknown[]) => send(...a) };
  }),
}));
// Only getSecret is stubbed; SecretUnavailableError stays the real class.
vi.mock("@/lib/secrets", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/secrets")>()),
  getSecret: (...a: unknown[]) => getSecretMock(...a),
}));

import {
  computeSecretHash,
  tokensFrom,
  challengeResult,
  signIn,
  completeNewPassword,
  submitMfaCode,
  refreshTokens,
  globalSignOut,
  readClientSecret,
  revokeRefreshToken,
  verifySoftwareToken,
} from "./cognito";
import { DescribeUserPoolClientCommand, RevokeTokenCommand } from "@aws-sdk/client-cognito-identity-provider";
import { SecretUnavailableError } from "@/lib/secrets";

describe("computeSecretHash", () => {
  it("is base64(HMAC-SHA256(clientSecret, username+clientId))", () => {
    const username = "a@x.com";
    const clientId = "client123";
    const clientSecret = "shhh";
    const expected = createHmac("sha256", clientSecret).update(username + clientId).digest("base64");
    expect(computeSecretHash(username, clientId, clientSecret)).toBe(expected);
  });
});

describe("tokensFrom (fail-closed)", () => {
  it("throws when AuthenticationResult is undefined", () => {
    expect(() => tokensFrom(undefined)).toThrow("Cognito returned no tokens");
  });

  it("throws when IdToken is missing", () => {
    expect(() => tokensFrom({ AccessToken: "a" })).toThrow("Cognito returned no tokens");
  });

  it("throws when AccessToken is missing", () => {
    expect(() => tokensFrom({ IdToken: "i" })).toThrow("Cognito returned no tokens");
  });

  it("returns mapped tokens when present, with optional refresh", () => {
    expect(tokensFrom({ IdToken: "i", AccessToken: "a", RefreshToken: "r" })).toEqual({
      idToken: "i",
      accessToken: "a",
      refreshToken: "r",
    });
    expect(tokensFrom({ IdToken: "i", AccessToken: "a" }).refreshToken).toBeUndefined();
  });
});

describe("challengeResult", () => {
  it("maps the supported challenge names", () => {
    expect(challengeResult("NEW_PASSWORD_REQUIRED", "s", "u").status).toBe("new_password_required");
    expect(challengeResult("SOFTWARE_TOKEN_MFA", "s", "u").status).toBe("mfa");
  });

  it("fails closed on unsupported challenges (MFA_SETUP, SMS_MFA)", () => {
    expect(challengeResult("MFA_SETUP", "s", "u").status).toBe("error");
    expect(challengeResult("SMS_MFA", "s", "u").status).toBe("error");
  });
});

describe("the Cognito client secret comes from lib/secrets.ts (serverless Phase 3)", () => {
  beforeEach(() => {
    send.mockReset();
    getSecretMock.mockReset();
    vi.stubEnv("COGNITO_REGION", "us-east-1");
    vi.stubEnv("COGNITO_CLIENT_ID", "client123");
    // Absent, exactly as on the web Lambda, which receives only COGNITO_CLIENT_SECRET_ARN.
    vi.stubEnv("COGNITO_CLIENT_SECRET", undefined);
  });
  afterEach(() => vi.unstubAllEnvs());

  it("signs the SECRET_HASH with the value getSecret resolved, not with process.env", async () => {
    getSecretMock.mockResolvedValue("from-secrets-manager");
    send.mockResolvedValue({ AuthenticationResult: { IdToken: "i", AccessToken: "a" } });

    await expect(signIn("a@x.com", "pw")).resolves.toMatchObject({ status: "ok" });

    expect(getSecretMock).toHaveBeenCalledWith("COGNITO_CLIENT_SECRET");
    const command = send.mock.calls[0]![0] as { input: { AuthParameters: Record<string, string> } };
    expect(command.input.AuthParameters.SECRET_HASH).toBe(
      computeSecretHash("a@x.com", "client123", "from-secrets-manager"),
    );
  });

  it("sends nothing to Cognito when the secret cannot be resolved", async () => {
    getSecretMock.mockRejectedValue(
      new SecretUnavailableError(
        "COGNITO_CLIENT_SECRET",
        "neither COGNITO_CLIENT_SECRET nor COGNITO_CLIENT_SECRET_ARN is set",
      ),
    );
    await expect(signIn("a@x.com", "pw")).rejects.toBeInstanceOf(SecretUnavailableError);
    expect(send).not.toHaveBeenCalled();
  });

  it("builds the client without the secret, so a call that sends no SECRET_HASH does not need it", async () => {
    // cognito.ts caches the client in a module-level singleton, so a prior test in this file
    // that already built it would let this test pass without exercising construction at all.
    // Reset the module registry and import a fresh copy (the vi.mock factories above stay in
    // force across the reset) so this test really does build the client from scratch.
    vi.resetModules();
    const fresh = await import("./cognito");
    send.mockResolvedValue({});
    await fresh.globalSignOut("access-token");
    expect(send).toHaveBeenCalledTimes(1);
    expect(getSecretMock).not.toHaveBeenCalled();
  });

  // Every function that sends a SECRET_HASH must go through credentials(), not just signIn:
  // each case names the raw user identifier it hashes and how to pull SECRET_HASH/SecretHash
  // back out of the exact command instance send() received.
  const secretHashCases: Array<{
    name: string;
    hashUser: string;
    invoke: () => Promise<unknown>;
    extractHash: (input: Record<string, unknown>) => unknown;
  }> = [
    {
      name: "signIn",
      hashUser: "a@x.com",
      invoke: () => signIn("a@x.com", "pw"),
      extractHash: (input) => (input.AuthParameters as Record<string, unknown>)?.SECRET_HASH,
    },
    {
      name: "completeNewPassword",
      hashUser: "d@x.com",
      invoke: () => completeNewPassword("d@x.com", "session-1", "NewPassw0rd!"),
      extractHash: (input) => (input.ChallengeResponses as Record<string, unknown>)?.SECRET_HASH,
    },
    {
      name: "submitMfaCode",
      hashUser: "e@x.com",
      invoke: () => submitMfaCode("e@x.com", "session-2", "123456"),
      extractHash: (input) => (input.ChallengeResponses as Record<string, unknown>)?.SECRET_HASH,
    },
    {
      name: "refreshTokens",
      hashUser: "f@x.com",
      invoke: () => refreshTokens("f@x.com", "refresh-token"),
      extractHash: (input) => (input.AuthParameters as Record<string, unknown>)?.SECRET_HASH,
    },
  ];

  it.each(secretHashCases)(
    "$name rejects with SecretUnavailableError and sends nothing when the secret cannot be resolved",
    async ({ invoke }) => {
      getSecretMock.mockRejectedValue(
        new SecretUnavailableError(
          "COGNITO_CLIENT_SECRET",
          "neither COGNITO_CLIENT_SECRET nor COGNITO_CLIENT_SECRET_ARN is set",
        ),
      );
      await expect(invoke()).rejects.toBeInstanceOf(SecretUnavailableError);
      expect(send).not.toHaveBeenCalled();
    },
  );

  it.each(secretHashCases)(
    "$name signs its command with the value getSecret resolved, not with process.env",
    async ({ invoke, hashUser, extractHash }) => {
      getSecretMock.mockResolvedValue("from-secrets-manager");
      // A shape every case can resolve against without throwing past the SECRET_HASH check:
      // refreshTokens calls tokensFrom unconditionally, so it needs real tokens here too.
      send.mockResolvedValue({ AuthenticationResult: { IdToken: "i", AccessToken: "a" } });

      await invoke().catch(() => undefined);

      expect(send).toHaveBeenCalledTimes(1);
      const sentInput = (send.mock.calls[0]![0] as { input: Record<string, unknown> }).input;
      expect(extractHash(sentInput)).toBe(
        computeSecretHash(hashUser, "client123", "from-secrets-manager"),
      );
    },
  );
});

// #653: the MFA setup page shows an error's text only when the error is one written for the person
// at the form, decided by name (lib/auth/user-facing-error.ts). A code Cognito answers with a
// status other than SUCCESS is that person's, so its error carries the name that lets it through.
describe("verifySoftwareToken", () => {
  beforeEach(() => {
    send.mockReset();
    vi.stubEnv("COGNITO_REGION", "us-east-1");
    vi.stubEnv("COGNITO_CLIENT_ID", "client123");
  });
  afterEach(() => vi.unstubAllEnvs());

  it("rejects a code that did not verify with a UserFacingError, keeping its wording", async () => {
    send.mockResolvedValue({ Status: "ERROR" });
    await expect(verifySoftwareToken("access-token", "000000")).rejects.toMatchObject({
      name: "UserFacingError",
      message: "MFA code verification failed",
    });
  });

  it("resolves when Cognito answers SUCCESS", async () => {
    send.mockResolvedValue({ Status: "SUCCESS" });
    await expect(verifySoftwareToken("access-token", "123456")).resolves.toBeUndefined();
  });
});

describe("revokeRefreshToken", () => {
  beforeEach(() => {
    send.mockReset();
    getSecretMock.mockReset();
    process.env.COGNITO_REGION = "us-east-1";
    process.env.COGNITO_CLIENT_ID = "client123";
  });

  it("sends one RevokeToken with the token, the client id and the client secret", async () => {
    getSecretMock.mockResolvedValue("from-secrets-manager");
    send.mockResolvedValue({});
    await revokeRefreshToken("r1");
    expect(send).toHaveBeenCalledTimes(1);
    const cmd = send.mock.calls[0]![0];
    expect(cmd).toBeInstanceOf(RevokeTokenCommand);
    expect(cmd.input).toEqual({
      Token: "r1",
      ClientId: "client123",
      ClientSecret: "from-secrets-manager",
    });
  });

  it("sends nothing when the secret cannot be read", async () => {
    getSecretMock.mockRejectedValue(new SecretUnavailableError("COGNITO_CLIENT_SECRET", "unset"));
    await expect(revokeRefreshToken("r1")).rejects.toBeInstanceOf(SecretUnavailableError);
    expect(send).not.toHaveBeenCalled();
  });
});

describe("readClientSecret", () => {
  beforeEach(() => {
    send.mockReset();
    vi.stubEnv("COGNITO_REGION", "us-east-1");
    vi.stubEnv("COGNITO_CLIENT_ID", "client123");
    vi.stubEnv("COGNITO_USER_POOL_ID", "us-east-1_Pool");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("asks once for the client it was given, in this install's pool, and returns its secret", async () => {
    send.mockResolvedValue({ UserPoolClient: { ClientId: "ops1", ClientSecret: "s3cret" } });
    await expect(readClientSecret("ops1")).resolves.toBe("s3cret");
    expect(send).toHaveBeenCalledTimes(1);
    const cmd = send.mock.calls[0]![0];
    expect(cmd).toBeInstanceOf(DescribeUserPoolClientCommand);
    expect(cmd.input).toEqual({ UserPoolId: "us-east-1_Pool", ClientId: "ops1" });
  });

  it("gives up on a Cognito that never answers, so the page that waits on it still renders", async () => {
    const stop = new AbortController();
    const timeout = vi.spyOn(AbortSignal, "timeout").mockReturnValue(stop.signal);
    send.mockImplementation(
      (_cmd: unknown, options?: { abortSignal?: AbortSignal }) =>
        new Promise((_resolve, reject) => {
          options?.abortSignal?.addEventListener("abort", () => reject(new Error("aborted")));
        }),
    );
    const read = readClientSecret("ops1");
    stop.abort();
    await expect(read).rejects.toThrow("aborted");
    expect(timeout).toHaveBeenCalledWith(10_000);
  });

  it.each([
    ["no client", {}],
    ["a client with no secret", { UserPoolClient: { ClientId: "ops1", ClientName: "a-name" } }],
    ["a client with an empty secret", { UserPoolClient: { ClientId: "ops1", ClientSecret: "" } }],
  ])("throws when the answer holds %s, and the error repeats none of the answer", async (_name, answer) => {
    send.mockResolvedValue(answer);
    await expect(readClientSecret("ops1")).rejects.toThrow(/^Cognito returned no secret for the app client$/);
  });

  it("asks nothing when the pool is not configured", async () => {
    vi.stubEnv("COGNITO_USER_POOL_ID", "");
    await expect(readClientSecret("ops1")).rejects.toThrow("COGNITO_USER_POOL_ID is required");
    expect(send).not.toHaveBeenCalled();
  });

  it("writes nothing to a log", async () => {
    const written = [
      vi.spyOn(process.stderr, "write").mockReturnValue(true),
      vi.spyOn(process.stdout, "write").mockReturnValue(true),
      ...(["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m).mockReturnValue(undefined)),
    ];
    send.mockResolvedValue({ UserPoolClient: { ClientSecret: "s3cret" } });
    await readClientSecret("ops1");
    for (const w of written) expect(w).not.toHaveBeenCalled();
  });
});
