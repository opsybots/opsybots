// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { SecretsProvider } from "@aws-lambda-powertools/parameters/secrets";
import { AWS_CONNECTION_TIMEOUT_MS, AWS_REQUEST_TIMEOUT_MS } from "@/lib/aws/client";

/**
 * The dashboard's one runtime secret family, the Cognito app client secret, read through ONE
 * accessor (serverless Phase 3, spec 5.4 item 1, decision D10).
 *
 * WHY. The web function gets `<NAME>_ARN`, not the secret's VALUE, so the value never sits in the
 * function's configuration, where anyone who can read that configuration would see it. The
 * function reads the secret itself.
 *
 * RULE. The injected value wins whenever it is set and non-empty, which keeps local development
 * (.env.local) exactly as it was: no Secrets Manager call, no client built, no IAM change. Only
 * when the value is absent is `<NAME>_ARN` read, through Powertools Parameters, which caches per
 * execution environment for SECRET_MAX_AGE_SECONDS, so a rotated secret reaches a warm Lambda
 * instance within five minutes.
 *
 * NEVER read the secret from process.env directly: that works in local development and breaks
 * on Lambda.
 * lib/secrets-direct-read.test.ts fails the build on a direct read.
 *
 * Errors carry the secret's NAME and never its value. A failed read keeps the SDK error as `cause`
 * for a debugger; callers log only the error's name (ops markers never carry messages).
 */

export type SecretName = "COGNITO_CLIENT_SECRET";

export const SECRET_NAMES = ["COGNITO_CLIENT_SECRET"] as const satisfies readonly SecretName[];

/** Resolves one secret's value. Production passes getSecret; the health probe wraps it in a timeout. */
export type ResolveSecret = (name: SecretName) => Promise<string>;

/** Powertools' per-instance cache lifetime for a secret read by ARN, in SECONDS (its unit). */
export const SECRET_MAX_AGE_SECONDS = 300;

/** An environment to read. process.env by default; callers that inject an env pass theirs. */
type Env = Readonly<Record<string, string | undefined>>;

/** A secret that is not configured at all, or whose Secrets Manager read failed or held no string. */
export class SecretUnavailableError extends Error {
  readonly secret: SecretName;

  constructor(secret: SecretName, reason: string, options?: { cause?: unknown }) {
    super(`${secret} is unavailable: ${reason}`, options);
    this.name = "SecretUnavailableError";
    this.secret = secret;
  }
}

export function isSecretName(name: string): name is SecretName {
  return (SECRET_NAMES as readonly string[]).includes(name);
}

/** Where `name` would come from, without reading it. For the health check's config test. */
export function secretSource(name: SecretName, env: Env = process.env): "env" | "arn" | "missing" {
  if (env[name]) return "env";
  if (env[`${name}_ARN`]) return "arn";
  return "missing";
}

let provider: SecretsProvider | null = null;

/**
 * Built on first use, so a runtime that always has the value injected (local development, tests)
 * never constructs a Secrets Manager client. ONE instance for the life of the process, because
 * Powertools keeps its cache on the provider: a provider per call would cache nothing.
 *
 * Built directly rather than through Powertools' getSecret() helper, whose default provider
 * constructs its client with the SDK's default of NO request timeout. The bound here is the house
 * one from lib/aws/client.ts (#183).
 */
function secretsProvider(): SecretsProvider {
  return (provider ??= new SecretsProvider({
    clientConfig: {
      requestHandler: {
        requestTimeout: AWS_REQUEST_TIMEOUT_MS,
        connectionTimeout: AWS_CONNECTION_TIMEOUT_MS,
      },
    },
  }));
}

/**
 * The secret's value: the injected `<NAME>` when set, else the secret whose ARN is `<NAME>_ARN`.
 * Throws SecretUnavailableError when neither is configured, the read fails, or the secret holds no
 * string.
 */
export async function getSecret(name: SecretName, env: Env = process.env): Promise<string> {
  const injected = env[name];
  if (injected) return injected;

  const arn = env[`${name}_ARN`];
  if (!arn) throw new SecretUnavailableError(name, `neither ${name} nor ${name}_ARN is set`);

  let value: unknown;
  try {
    value = await secretsProvider().get(arn, { maxAge: SECRET_MAX_AGE_SECONDS });
  } catch (e) {
    throw new SecretUnavailableError(name, `reading ${name}_ARN from Secrets Manager failed`, { cause: e });
  }
  if (typeof value !== "string" || value === "") {
    throw new SecretUnavailableError(name, `${name}_ARN names a secret with no string value`);
  }
  return value;
}
