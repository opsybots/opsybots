// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { createHmac } from "node:crypto";
import {
  CognitoIdentityProviderClient,
  ChangePasswordCommand,
  DescribeUserPoolClientCommand,
  InitiateAuthCommand,
  RespondToAuthChallengeCommand,
  GlobalSignOutCommand,
  RevokeTokenCommand,
  AssociateSoftwareTokenCommand,
  VerifySoftwareTokenCommand,
  SetUserMFAPreferenceCommand,
  GetUserCommand,
  type AuthenticationResultType,
} from "@aws-sdk/client-cognito-identity-provider";
import type { AuthTokens } from "./cookies";
import { getSecret } from "@/lib/secrets";
import { UserFacingError } from "./user-facing-error";

export function computeSecretHash(username: string, clientId: string, clientSecret: string): string {
  return createHmac("sha256", clientSecret).update(username + clientId).digest("base64");
}

interface CognitoEnv {
  region: string;
  clientId: string;
}
function env(): CognitoEnv {
  const region = process.env.COGNITO_REGION;
  const clientId = process.env.COGNITO_CLIENT_ID;
  if (!region || !clientId) {
    throw new Error("COGNITO_REGION / COGNITO_CLIENT_ID are required");
  }
  return { region, clientId };
}

/**
 * The app client id and its secret, for the calls that must send a SECRET_HASH.
 *
 * The secret comes through lib/secrets.ts, never process.env directly (serverless Phase 3): the web
 * Lambda gets only COGNITO_CLIENT_SECRET_ARN, because the secret's versions are write-only in
 * Terraform and cannot be placed in a Lambda environment; local development may inject the value. A missing or
 * unreadable secret rejects with SecretUnavailableError before anything is sent to Cognito.
 */
async function credentials(): Promise<{ clientId: string; clientSecret: string }> {
  const { clientId } = env();
  return { clientId, clientSecret: await getSecret("COGNITO_CLIENT_SECRET") };
}

// Region is a fixed deployment constant (COGNITO_REGION), so a process-wide
// singleton is correct; env() also validates the required vars are present. Building the client
// reads no secret, so the calls that send no SECRET_HASH do not depend on one.
let _client: CognitoIdentityProviderClient | null = null;
function client(): CognitoIdentityProviderClient {
  return (_client ??= new CognitoIdentityProviderClient({ region: env().region }));
}

/** Shape returned to the login UI: either tokens, a challenge to continue, or an error. */
export type SignInResult =
  | { status: "ok"; tokens: AuthTokens }
  | { status: "new_password_required"; session: string; username: string }
  | { status: "mfa"; session: string; username: string }
  | { status: "error"; message: string };

/** Exported for unit testing — rejects partial/empty Cognito results (fail-closed). */
export function tokensFrom(r: AuthenticationResultType | undefined): AuthTokens {
  if (!r?.IdToken || !r.AccessToken) throw new Error("Cognito returned no tokens");
  return { idToken: r.IdToken, accessToken: r.AccessToken, refreshToken: r.RefreshToken };
}

/**
 * Map a Cognito ChallengeName to a UI result. Only NEW_PASSWORD_REQUIRED and
 * SOFTWARE_TOKEN_MFA are handled at login time; SMS_MFA, MFA_SETUP (handled
 * post-login via access token), and anything else fall through to a fail-closed
 * error — the pool is provisioned TOTP-only with OPTIONAL MFA. Exported for unit testing.
 */
export function challengeResult(name: string | undefined, session: string, username: string): SignInResult {
  switch (name) {
    case "NEW_PASSWORD_REQUIRED":
      return { status: "new_password_required", session, username };
    case "SOFTWARE_TOKEN_MFA":
      return { status: "mfa", session, username };
    default:
      return { status: "error", message: `unsupported challenge: ${name}` };
  }
}

export async function signIn(username: string, password: string): Promise<SignInResult> {
  const { clientId, clientSecret } = await credentials();
  const out = await client().send(
    new InitiateAuthCommand({
      AuthFlow: "USER_PASSWORD_AUTH",
      ClientId: clientId,
      AuthParameters: {
        USERNAME: username,
        PASSWORD: password,
        SECRET_HASH: computeSecretHash(username, clientId, clientSecret),
      },
    }),
  );
  if (out.AuthenticationResult) return { status: "ok", tokens: tokensFrom(out.AuthenticationResult) };
  return challengeResult(out.ChallengeName, out.Session ?? "", username);
}

export async function completeNewPassword(
  username: string,
  session: string,
  newPassword: string,
): Promise<SignInResult> {
  const { clientId, clientSecret } = await credentials();
  const out = await client().send(
    new RespondToAuthChallengeCommand({
      ChallengeName: "NEW_PASSWORD_REQUIRED",
      ClientId: clientId,
      Session: session,
      ChallengeResponses: {
        USERNAME: username,
        NEW_PASSWORD: newPassword,
        SECRET_HASH: computeSecretHash(username, clientId, clientSecret),
      },
    }),
  );
  if (out.AuthenticationResult) return { status: "ok", tokens: tokensFrom(out.AuthenticationResult) };
  return challengeResult(out.ChallengeName, out.Session ?? "", username);
}

export async function submitMfaCode(username: string, session: string, code: string): Promise<SignInResult> {
  const { clientId, clientSecret } = await credentials();
  const out = await client().send(
    new RespondToAuthChallengeCommand({
      ChallengeName: "SOFTWARE_TOKEN_MFA",
      ClientId: clientId,
      Session: session,
      ChallengeResponses: {
        USERNAME: username,
        SOFTWARE_TOKEN_MFA_CODE: code,
        SECRET_HASH: computeSecretHash(username, clientId, clientSecret),
      },
    }),
  );
  if (out.AuthenticationResult) return { status: "ok", tokens: tokensFrom(out.AuthenticationResult) };
  return challengeResult(out.ChallengeName, out.Session ?? "", username);
}

export async function refreshTokens(username: string, refreshToken: string): Promise<AuthTokens> {
  const { clientId, clientSecret } = await credentials();
  const out = await client().send(
    new InitiateAuthCommand({
      AuthFlow: "REFRESH_TOKEN_AUTH",
      ClientId: clientId,
      AuthParameters: {
        REFRESH_TOKEN: refreshToken,
        SECRET_HASH: computeSecretHash(username, clientId, clientSecret),
      },
    }),
  );
  // Cognito omits RefreshToken on REFRESH_TOKEN_AUTH; the existing refresh cookie
  // is preserved by setAuthCookies (it only writes refresh when present).
  return tokensFrom(out.AuthenticationResult);
}

export async function globalSignOut(accessToken: string): Promise<void> {
  await client().send(new GlobalSignOutCommand({ AccessToken: accessToken }));
}

/** Ends the sign-in this refresh token belongs to and nothing else, so the person's other
 *  sign-ins (an agent's included) keep working. globalSignOut is the one that ends them all. */
export async function revokeRefreshToken(refreshToken: string): Promise<void> {
  const { clientId, clientSecret } = await credentials();
  await client().send(
    new RevokeTokenCommand({ Token: refreshToken, ClientId: clientId, ClientSecret: clientSecret }),
  );
}

/** An app client's secret, read from this install's pool: for the Agent access page, and only when an
 *  admin opens it. Never log the answer. The time limit covers the retries too, so a Cognito that does
 *  not answer costs the page the secret and not the render. */
export async function readClientSecret(clientId: string): Promise<string> {
  const userPoolId = process.env.COGNITO_USER_POOL_ID;
  if (!userPoolId) throw new Error("COGNITO_USER_POOL_ID is required to read an app client's secret");
  const out = await client().send(
    new DescribeUserPoolClientCommand({ UserPoolId: userPoolId, ClientId: clientId }),
    { abortSignal: AbortSignal.timeout(10_000) },
  );
  const secret = out.UserPoolClient?.ClientSecret;
  if (!secret) throw new Error("Cognito returned no secret for the app client");
  return secret;
}

/** Begin TOTP enrollment for a signed-in user (post-login, access-token based). */
export async function associateSoftwareToken(accessToken: string): Promise<{ secret: string }> {
  const out = await client().send(new AssociateSoftwareTokenCommand({ AccessToken: accessToken }));
  if (!out.SecretCode) throw new Error("AssociateSoftwareToken returned no SecretCode");
  return { secret: out.SecretCode };
}

/** Verify the first TOTP code to complete enrollment (post-login). */
export async function verifySoftwareToken(accessToken: string, code: string): Promise<void> {
  const out = await client().send(
    new VerifySoftwareTokenCommand({ AccessToken: accessToken, UserCode: code }),
  );
  if (out.Status !== "SUCCESS") throw new UserFacingError("MFA code verification failed");
}

export async function setTotpPreferred(accessToken: string): Promise<void> {
  await client().send(
    new SetUserMFAPreferenceCommand({
      AccessToken: accessToken,
      SoftwareTokenMfaSettings: { Enabled: true, PreferredMfa: true },
    }),
  );
}

/** Change the signed-in user's password (post-login, access-token based).
 *  Cognito distinguishes a wrong current password (NotAuthorizedException) from a
 *  policy violation (InvalidPasswordException); both surface to the caller as-is so
 *  the form can say which went wrong. */
export async function changePassword(
  accessToken: string,
  previous: string,
  proposed: string,
): Promise<void> {
  await client().send(
    new ChangePasswordCommand({
      AccessToken: accessToken,
      PreviousPassword: previous,
      ProposedPassword: proposed,
    }),
  );
}

/** Whether the signed-in user has a TOTP authenticator enrolled. */
export async function getMfaStatus(accessToken: string): Promise<{ totpEnabled: boolean }> {
  const out = await client().send(new GetUserCommand({ AccessToken: accessToken }));
  return { totpEnabled: (out.UserMFASettingList ?? []).includes("SOFTWARE_TOKEN_MFA") };
}

/** Turn TOTP off for the signed-in user. The pool is OPTIONAL MFA, so removing the
 *  only factor is allowed; the confirm step lives in the UI. */
export async function setTotpDisabled(accessToken: string): Promise<void> {
  await client().send(
    new SetUserMFAPreferenceCommand({
      AccessToken: accessToken,
      SoftwareTokenMfaSettings: { Enabled: false, PreferredMfa: false },
    }),
  );
}
