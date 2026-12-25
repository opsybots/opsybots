// SPDX-License-Identifier: Apache-2.0
import { isExpectedUserError } from "@/lib/observability/ops-event";

/**
 * What a public auth page may show for an error (serverless Phase 3, spec 5.4 item 1). The
 * dashboard runs in the customer's own AWS account (customer-edition spec 4.8), so "on our side"
 * would send them waiting on OpsyBots for a failure only their own install can show and fix. It
 * names no configuration either, for the reason below.
 */
export const SERVICE_UNAVAILABLE_MESSAGE =
  "Something went wrong in the dashboard. Please try again in a few minutes.";

/**
 * An error whose message was written for the person at the form, so a page may show it.
 * Detected by `name`, never by `instanceof`, for the reason below.
 */
export class UserFacingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UserFacingError";
  }
}

/**
 * The message an auth page (sign-in, and MFA setup) shows when its action fails.
 *
 * AN ALLOWLIST, BY NAME (#653). An error's own message reaches the page only when it is one of the
 * user's own mistakes, which is exactly what the logging treats as user behavior
 * (`isExpectedUserError`, lib/observability/ops-event.ts: a wrong password, a bad or expired code,
 * a password the policy refuses, throttling, or a `UserFacingError`), and never when it names the
 * app client. Everything else gets SERVICE_UNAVAILABLE_MESSAGE. One list decides both, so an error
 * hidden from the page is never also dropped from the logs. These actions used to pass every
 * Error's message through, so a deploy missing COGNITO_REGION or COGNITO_CLIENT_ID showed those
 * names to anonymous visitors, and so would a Cognito "User pool client <id> does not exist" or a
 * network error naming the Cognito host: the #478 class, where nothing public names configuration.
 *
 * WHY BY NAME. A bundler (Turbopack, OpenNext) can place a module in more than one chunk, and
 * `instanceof` then fails silently against the second copy of the class. The Cognito SDK's errors
 * carry their exception as `name`, and `UserFacingError` sets its own explicitly for this. A
 * failed secret read (lib/secrets.ts's `SecretUnavailableError`, whose message names the secret
 * and its `<NAME>_ARN`) is on neither list, so it still gets the generic message.
 *
 * A thrown value that is not an Error gets the caller's fallback, exactly as before.
 */
export function userFacingErrorMessage(err: unknown, fallback: string): string {
  if (!(err instanceof Error)) return fallback;
  if (!isExpectedUserError(err)) return SERVICE_UNAVAILABLE_MESSAGE;
  // Whatever Cognito's wording, a message that names the app client is configuration.
  const clientId = process.env.COGNITO_CLIENT_ID;
  if (clientId && err.message.includes(clientId)) return SERVICE_UNAVAILABLE_MESSAGE;
  return err.message;
}
