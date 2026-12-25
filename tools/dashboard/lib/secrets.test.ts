// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AWS_CONNECTION_TIMEOUT_MS, AWS_REQUEST_TIMEOUT_MS } from "@/lib/aws/client";

const { providerCtor, providerGet } = vi.hoisted(() => ({
  providerCtor: vi.fn(),
  providerGet: vi.fn(),
}));

// THE seam to AWS in this file. lib/secrets.ts reads a secret by ARN through a Powertools
// SecretsProvider; replacing that class means nothing here can reach Secrets Manager, and both the
// provider's construction and every get() are observable. Powertools' own cache lives inside the
// real provider and is not exercised here: what is pinned is the maxAge this module asks for, and
// that the module keeps ONE provider (the cache lives on the instance).
vi.mock("@aws-lambda-powertools/parameters/secrets", () => ({
  SecretsProvider: vi.fn(function (options: unknown) {
    providerCtor(options);
    return { get: (...args: unknown[]) => providerGet(...args) };
  }),
}));

const ROOT = fileURLToPath(new URL("..", import.meta.url)); // tools/dashboard
const ARN =
  "arn:aws:secretsmanager:us-east-1:111122223333:secret:opsybots/dashboard/cognito-client-secret-AbCdEf";

/** A fresh copy of the module, so its lazily built provider starts unbuilt in every test. */
async function load() {
  vi.resetModules();
  return import("./secrets");
}

beforeEach(() => {
  providerCtor.mockReset();
  providerGet.mockReset();
  vi.stubEnv("COGNITO_CLIENT_SECRET", undefined);
  vi.stubEnv("COGNITO_CLIENT_SECRET_ARN", undefined);
});
afterEach(() => vi.unstubAllEnvs());

describe("secretSource", () => {
  it("is env when the value is set, even when an ARN is set too", async () => {
    const { secretSource } = await load();
    expect(
      secretSource("COGNITO_CLIENT_SECRET", { COGNITO_CLIENT_SECRET: "injected-value", COGNITO_CLIENT_SECRET_ARN: ARN }),
    ).toBe("env");
  });

  it("is arn when only the ARN is set, treating an empty value as unset", async () => {
    const { secretSource } = await load();
    expect(secretSource("COGNITO_CLIENT_SECRET", { COGNITO_CLIENT_SECRET_ARN: ARN })).toBe("arn");
    expect(secretSource("COGNITO_CLIENT_SECRET", { COGNITO_CLIENT_SECRET: "", COGNITO_CLIENT_SECRET_ARN: ARN })).toBe("arn");
  });

  it("is missing when neither is set, or both are empty", async () => {
    const { secretSource } = await load();
    expect(secretSource("COGNITO_CLIENT_SECRET", {})).toBe("missing");
    expect(secretSource("COGNITO_CLIENT_SECRET", { COGNITO_CLIENT_SECRET: "", COGNITO_CLIENT_SECRET_ARN: "" })).toBe("missing");
  });

  it("reads process.env when no env is passed", async () => {
    const { secretSource } = await load();
    vi.stubEnv("COGNITO_CLIENT_SECRET_ARN", ARN);
    expect(secretSource("COGNITO_CLIENT_SECRET")).toBe("arn");
  });
});

describe("SECRET_NAMES and isSecretName", () => {
  it("lists exactly the one secret name", async () => {
    const { SECRET_NAMES } = await load();
    expect(SECRET_NAMES).toEqual(["COGNITO_CLIENT_SECRET"]);
  });

  it("is true for a secret name and false for an unrelated env var", async () => {
    const { isSecretName } = await load();
    expect(isSecretName("COGNITO_CLIENT_SECRET")).toBe(true);
    expect(isSecretName("COGNITO_REGION")).toBe(false);
  });
});

describe("getSecret", () => {
  it("returns the injected value and never builds a Secrets Manager client (local development, tests)", async () => {
    const { getSecret } = await load();
    vi.stubEnv("COGNITO_CLIENT_SECRET", "injected-value");
    vi.stubEnv("COGNITO_CLIENT_SECRET_ARN", ARN); // present, and still not read
    await expect(getSecret("COGNITO_CLIENT_SECRET")).resolves.toBe("injected-value");
    expect(providerCtor).not.toHaveBeenCalled();
    expect(providerGet).not.toHaveBeenCalled();
  });

  it("treats an empty injected value as unset and falls through to the ARN, like secretSource", async () => {
    const { getSecret } = await load();
    providerGet.mockResolvedValue("from-secrets-manager");
    await expect(
      getSecret("COGNITO_CLIENT_SECRET", { COGNITO_CLIENT_SECRET: "", COGNITO_CLIENT_SECRET_ARN: ARN }),
    ).resolves.toBe("from-secrets-manager");
    expect(providerGet).toHaveBeenCalledExactlyOnceWith(ARN, { maxAge: 300 });
  });

  it("rejects when the value and the ARN are both empty, without building a Secrets Manager client", async () => {
    const { getSecret, SecretUnavailableError } = await load();
    await expect(
      getSecret("COGNITO_CLIENT_SECRET", { COGNITO_CLIENT_SECRET: "", COGNITO_CLIENT_SECRET_ARN: "" }),
    ).rejects.toBeInstanceOf(SecretUnavailableError);
    expect(providerCtor).not.toHaveBeenCalled();
  });

  it("reads the secret named by <NAME>_ARN with a 300-second cache when no value is injected (the web Lambda)", async () => {
    const { getSecret } = await load();
    vi.stubEnv("COGNITO_CLIENT_SECRET_ARN", ARN);
    providerGet.mockResolvedValue("from-secrets-manager");
    await expect(getSecret("COGNITO_CLIENT_SECRET")).resolves.toBe("from-secrets-manager");
    // 300 is the spec's five-minute cache (5.4 item 1), in Powertools' unit, SECONDS.
    expect(providerGet).toHaveBeenCalledExactlyOnceWith(ARN, { maxAge: 300 });
  });

  it("builds ONE provider, with the house SDK timeouts, and reuses it so Powertools' cache survives", async () => {
    const { getSecret } = await load();
    vi.stubEnv("COGNITO_CLIENT_SECRET_ARN", ARN);
    providerGet.mockResolvedValue("from-secrets-manager");
    await getSecret("COGNITO_CLIENT_SECRET");
    await getSecret("COGNITO_CLIENT_SECRET");
    // #183: the SDK's default is NO request timeout, and Powertools' getSecret() helper builds its
    // client with that default. Asserted at the constructor, like lib/aws/client.test.ts does.
    expect(providerCtor).toHaveBeenCalledExactlyOnceWith({
      clientConfig: {
        requestHandler: {
          requestTimeout: AWS_REQUEST_TIMEOUT_MS,
          connectionTimeout: AWS_CONNECTION_TIMEOUT_MS,
        },
      },
    });
    expect(providerGet).toHaveBeenCalledTimes(2);
  });

  it("reads the env it is given rather than process.env", async () => {
    const { getSecret } = await load();
    vi.stubEnv("COGNITO_CLIENT_SECRET", "from-process-env");
    await expect(
      getSecret("COGNITO_CLIENT_SECRET", { COGNITO_CLIENT_SECRET: "from-argument" }),
    ).resolves.toBe("from-argument");

    // Same rule on the ARN path. process.env has no COGNITO_CLIENT_SECRET_ARN (beforeEach
    // cleared it); only the given env carries one. Reading process.env here instead of the
    // given env would see undefined and throw, rather than resolving through the provider.
    providerGet.mockResolvedValue("from-secrets-manager");
    await expect(
      getSecret("COGNITO_CLIENT_SECRET", { COGNITO_CLIENT_SECRET_ARN: ARN }),
    ).resolves.toBe("from-secrets-manager");
    expect(providerGet).toHaveBeenCalledExactlyOnceWith(ARN, { maxAge: 300 });
  });

  it("throws SecretUnavailableError naming both variables when neither is set", async () => {
    const { getSecret, SecretUnavailableError } = await load();
    const err = await getSecret("COGNITO_CLIENT_SECRET").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SecretUnavailableError);
    expect(err).toMatchObject({ name: "SecretUnavailableError", secret: "COGNITO_CLIENT_SECRET" });
    expect((err as Error).message).toContain("COGNITO_CLIENT_SECRET_ARN");
    expect(providerCtor).not.toHaveBeenCalled();
  });

  it("wraps a failed read in SecretUnavailableError and keeps the SDK error as its cause", async () => {
    const { getSecret, SecretUnavailableError } = await load();
    vi.stubEnv("COGNITO_CLIENT_SECRET_ARN", ARN);
    const sdkError = Object.assign(new Error("not authorized to perform secretsmanager:GetSecretValue"), {
      name: "AccessDeniedException",
    });
    providerGet.mockRejectedValue(sdkError);
    const err = await getSecret("COGNITO_CLIENT_SECRET").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SecretUnavailableError);
    expect((err as Error).cause).toBe(sdkError);
    // The message names the ARN variable, never the SDK error's own message (which could carry
    // account or resource detail): "Errors carry the secret's NAME and never its value."
    expect((err as Error).message).toBe(
      "COGNITO_CLIENT_SECRET is unavailable: reading COGNITO_CLIENT_SECRET_ARN from Secrets Manager failed",
    );
  });

  it("rejects a secret with no string value (a SecretBinary secret, or an empty string)", async () => {
    const { getSecret, SecretUnavailableError } = await load();
    vi.stubEnv("COGNITO_CLIENT_SECRET_ARN", ARN);
    providerGet.mockResolvedValueOnce(new Uint8Array([1, 2, 3]));
    const binaryErr = await getSecret("COGNITO_CLIENT_SECRET").catch((e: unknown) => e);
    expect(binaryErr).toBeInstanceOf(SecretUnavailableError);
    // Pinned exactly so the secret's bytes (or any stringified form of them) cannot ride along.
    expect((binaryErr as Error).message).toBe(
      "COGNITO_CLIENT_SECRET is unavailable: COGNITO_CLIENT_SECRET_ARN names a secret with no string value",
    );
    providerGet.mockResolvedValueOnce("");
    await expect(getSecret("COGNITO_CLIENT_SECRET")).rejects.toBeInstanceOf(SecretUnavailableError);
  });
});

describe("the Powertools Parameters dependency", () => {
  // 2.36.0's one Parameters change keys the cache on the request options as well as the name,
  // excluding maxAge; getSecret passes only maxAge, so its cache hits exactly as before. 2.37.0 adds
  // the AppConfig agent reader and two error classes, routes SSMProvider.getParametersByName through
  // get() and merges DynamoDBProvider's sdkOptions; SecretsProvider and SSMProvider.get, the two
  // calls this app makes, are unchanged.
  it("is pinned exactly at 2.37.0", () => {
    const pkg = JSON.parse(readFileSync(path.join(ROOT, "package.json"), "utf8")) as {
      dependencies: Record<string, string>;
    };
    expect(pkg.dependencies["@aws-lambda-powertools/parameters"]).toBe("2.37.0");
    const installed = JSON.parse(
      readFileSync(path.join(ROOT, "node_modules", "@aws-lambda-powertools", "parameters", "package.json"), "utf8"),
    ) as { version: string };
    expect(installed.version).toBe("2.37.0");
  });

  // Powertools declares @aws-sdk/client-secrets-manager as an OPTIONAL PEER, so it must resolve to
  // the app's own copy. A second copy would be a second SDK version in the bundle, untested.
  it("reads through the SAME Secrets Manager client the app installs, not a second SDK copy", () => {
    const req = createRequire(import.meta.url);
    const ours = req.resolve("@aws-sdk/client-secrets-manager");
    const fromPowertools = createRequire(req.resolve("@aws-lambda-powertools/parameters/secrets")).resolve(
      "@aws-sdk/client-secrets-manager",
    );
    expect(fromPowertools).toBe(ours);
  });
});
