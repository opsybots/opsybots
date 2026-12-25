// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { randomBytes } from "node:crypto";
import {
  CognitoIdentityProviderClient,
  AdminCreateUserCommand,
  AdminDeleteUserCommand,
  AdminGetUserCommand,
  AdminSetUserPasswordCommand,
  AdminUserGlobalSignOutCommand,
  ListUsersCommand,
  UserNotFoundException,
  UsernameExistsException,
} from "@aws-sdk/client-cognito-identity-provider";

/**
 * The admin side of Cognito, for the customer edition's people management (spec 4.5) and the
 * install bootstrap (spec 4.4).
 *
 * The Username on every call is the person's email. The pool is built with
 * username_attributes = ["email"] (the install template), so Cognito keys the login by email and
 * generates the opaque username itself, the same way `pnpm db:add-member` has always created one.
 * Callers pass the email lower-cased.
 *
 * IAM: the customer edition's web role needs cognito-idp:AdminCreateUser, AdminGetUser,
 * AdminDeleteUser, ListUsers, AdminSetUserPassword and AdminUserGlobalSignOut on its own pool
 * (spec section 5; the last two are the password reset's).
 *
 * Every call here is a side effect outside the database, so no caller may make one inside a
 * withTx: DSQL re-runs a transaction's callback on a conflict, and an email cannot be un-sent.
 *
 * The pool's own setup matters here too (spec section 11's note for E): its invitation message
 * template must contain the dashboard URL and the `{####}` placeholder, or a new teammate's
 * temporary-password email has nowhere to send them and no code to show, and case-insensitive
 * usernames are recommended, since the app lower-cases every address it writes while the sign-in
 * form sends whatever the person types.
 */
export interface CognitoAdmin {
  /** AdminCreateUser (Cognito emails a temporary password) unless the login exists; returns its sub. */
  createLogin(email: string): Promise<{ sub: string; created: boolean }>;
  /** AdminCreateUser with MessageAction RESEND. */
  resendLogin(email: string): Promise<void>;
  /** AdminUserGlobalSignOut: every refresh token this person holds stops working, an AI agent's
   *  included. A token already issued works until it ends, at most an hour. */
  endSignIns(email: string): Promise<void>;
  /** AdminSetUserPassword with a random temporary password nobody is ever told. The old password
   *  stops working, and the login is back in the state where resendLogin is accepted. */
  replacePassword(email: string): Promise<void>;
  /** AdminDeleteUser; UserNotFoundException counts as already deleted. */
  deleteLogin(email: string): Promise<{ deleted: boolean }>;
  /** Lower-cased emails of users in FORCE_CHANGE_PASSWORD (ListUsers, all pages). */
  pendingEmails(): Promise<Set<string>>;
}

/**
 * The status of a login that is waiting for its person to sign in with a temporary password: one
 * an admin just created, or one whose password an admin reset. It is also the only status in which
 * Cognito accepts MessageAction RESEND, which is why /members offers Resend only beside these.
 */
const WAITING_FOR_SIGN_IN = "FORCE_CHANGE_PASSWORD";

/** ListUsers' largest page. The pools are small, so one render walks a page or two. */
const LIST_USERS_PAGE = 60;

export function makeCognitoAdmin(deps: {
  client: CognitoIdentityProviderClient;
  userPoolId: string;
}): CognitoAdmin {
  const { client, userPoolId } = deps;
  return {
    async createLogin(email) {
      let created = true;
      try {
        await client.send(
          new AdminCreateUserCommand({
            UserPoolId: userPoolId,
            Username: email,
            UserAttributes: [
              { Name: "email", Value: email },
              // Verified at creation, as db:add-member does: an admin vouched for the address,
              // and Cognito's own email delivers the temporary password to it.
              { Name: "email_verified", Value: "true" },
            ],
            DesiredDeliveryMediums: ["EMAIL"],
          }),
        );
      } catch (e) {
        // The person already has a login, so nothing was created and nothing was emailed. The
        // caller carries on with the existing login's sub, which is what makes the bootstrap and
        // a repeated Add member idempotent.
        if (!(e instanceof UsernameExistsException)) throw e;
        created = false;
      }
      // Read in both cases: AdminCreateUser's response carries the sub only when it created.
      const got = await client.send(new AdminGetUserCommand({ UserPoolId: userPoolId, Username: email }));
      const sub = got.UserAttributes?.find((a) => a.Name === "sub")?.Value;
      if (!sub) throw new Error("Cognito returned the login without a sub");
      return { sub, created };
    },

    async resendLogin(email) {
      // A new temporary password, which also recovers one that expired before it was used. Cognito
      // refuses this (UnsupportedUserStateException) once the person has signed in, until
      // replacePassword puts the login back; the caller explains that to the admin.
      await client.send(
        new AdminCreateUserCommand({
          UserPoolId: userPoolId,
          Username: email,
          MessageAction: "RESEND",
          DesiredDeliveryMediums: ["EMAIL"],
        }),
      );
    },

    async endSignIns(email) {
      await client.send(new AdminUserGlobalSignOutCommand({ UserPoolId: userPoolId, Username: email }));
    },

    async replacePassword(email) {
      // The password exists only inside this call: it is never returned, logged or kept, and the
      // resend that follows replaces it with the one Cognito emails. 256 random bits, behind one
      // character of each kind the pool asks for.
      await client.send(
        new AdminSetUserPasswordCommand({
          UserPoolId: userPoolId,
          Username: email,
          Password: `Aa1${randomBytes(32).toString("base64url")}`,
          Permanent: false,
        }),
      );
    },

    async deleteLogin(email) {
      try {
        await client.send(new AdminDeleteUserCommand({ UserPoolId: userPoolId, Username: email }));
        return { deleted: true };
      } catch (e) {
        // Already gone counts as done, so a Remove that failed after this step can be run again.
        if (e instanceof UserNotFoundException) return { deleted: false };
        throw e;
      }
    },

    async pendingEmails() {
      const pending = new Set<string>();
      let token: string | undefined;
      do {
        const page = await client.send(
          new ListUsersCommand({
            UserPoolId: userPoolId,
            Limit: LIST_USERS_PAGE,
            AttributesToGet: ["email"],
            PaginationToken: token,
          }),
        );
        for (const user of page.Users ?? []) {
          if (user.UserStatus !== WAITING_FOR_SIGN_IN) continue;
          const email = user.Attributes?.find((a) => a.Name === "email")?.Value;
          if (email) pending.add(email.trim().toLowerCase());
        }
        token = page.PaginationToken;
      } while (token);
      return pending;
    },
  };
}

/**
 * The AWS SDK v3 defaults `connectionTimeout` and `requestTimeout` to 0, DISABLED, so a stalled
 * socket never settles and never errors (see lib/email/ses.ts's SES_HTTP_TIMEOUTS, the same fix for
 * the same reason). Without this, a stalled ListUsers hangs /members instead of merely hiding the
 * "Waiting for sign-in" indicator (page.tsx's notSignedInEmails). `throwOnRequestTimeout` is the
 * load-bearing half: a `requestTimeout` on its own only logs a warning on breach.
 */
export const COGNITO_ADMIN_HTTP_TIMEOUTS = {
  connectionTimeout: 3_000,
  requestTimeout: 10_000,
  throwOnRequestTimeout: true,
} as const;

// The region is a fixed deployment constant, so one client per process is correct, as in
// lib/auth/cognito.ts. The pool id is read on every call, which costs nothing.
let _client: CognitoIdentityProviderClient | null = null;

export function getCognitoAdmin(): CognitoAdmin {
  const region = process.env.COGNITO_REGION;
  const userPoolId = process.env.COGNITO_USER_POOL_ID;
  if (!region || !userPoolId) {
    throw new Error("COGNITO_REGION and COGNITO_USER_POOL_ID are required to manage logins");
  }
  _client ??= new CognitoIdentityProviderClient({
    region,
    requestHandler: { ...COGNITO_ADMIN_HTTP_TIMEOUTS },
  });
  return makeCognitoAdmin({ client: _client, userPoolId });
}
