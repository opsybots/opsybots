// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { SESv2Client } from "@aws-sdk/client-sesv2";

/**
 * Every SES call in this app is bounded in time, deliberately and explicitly.
 *
 * The AWS SDK v3 defaults `connectionTimeout` and `requestTimeout` to 0, which means DISABLED,
 * so a stalled socket produces no error and no rejection: the promise simply never settles. A
 * background job waiting on one would then hang with every alarm green (#336), which is the reason
 * these are set.
 *
 * `throwOnRequestTimeout` is the load-bearing half of the pair, and it is easy to miss. Quoting
 * @smithy/types: "users must also opt-in for request timeout thrown errors. Without this setting,
 * a breach of the request timeout will be logged as a warning." A `requestTimeout` on its own
 * narrates the hang rather than ending it, so setting one without the other looks like a fix and
 * is not one.
 *
 * The values are sized for SendEmail, which normally answers in well under a second. They are
 * ceilings for a broken socket, not a latency budget, and the SDK still retries (default
 * maxAttempts 3) on top of them.
 */
export const SES_HTTP_TIMEOUTS = {
  connectionTimeout: 3_000,
  requestTimeout: 10_000,
  throwOnRequestTimeout: true,
} as const;

let _client: SESv2Client | null = null;

/** Shared SES v2 client (region from COGNITO_REGION). Used by report delivery. */
export function getSesClient(): SESv2Client {
  return (_client ??= new SESv2Client({
    region: process.env.COGNITO_REGION,
    requestHandler: { ...SES_HTTP_TIMEOUTS },
  }));
}
