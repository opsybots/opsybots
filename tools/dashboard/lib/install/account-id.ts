// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";

/**
 * The AWS account this dashboard runs in, or null when it cannot be read just now.
 *
 * Calls STS directly, NOT through lib/aws/sts.ts's getCallerIdentity: that helper turns every
 * failure into `undefined`, and a network failure must never read as an account that has no id.
 *
 * A success is kept for the life of the process, because the account a running function is in
 * cannot change. A failure is never kept, so the next request tries again after the SDK's own
 * retries. GetCallerIdentity needs no IAM permission, so the install template grants nothing.
 */
export function makeInstallAccountId(
  call: () => Promise<{ Account?: string }>,
): () => Promise<string | null> {
  let known: string | null = null;
  return async () => {
    if (known) return known;
    try {
      const account = (await call()).Account;
      if (account && /^\d{12}$/.test(account)) {
        known = account;
        return account;
      }
      return null;
    } catch {
      return null;
    }
  };
}

let client: STSClient | null = null;

export const installAccountId = makeInstallAccountId(() =>
  (client ??= new STSClient({ region: process.env.AWS_REGION ?? "us-east-1" })).send(
    new GetCallerIdentityCommand({}),
  ),
);
