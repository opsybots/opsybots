// SPDX-License-Identifier: Apache-2.0
/**
 * The app's one AWS-access failure type. It lived in `s3.ts` until the control-plane KMS path
 * needed to throw it too (spec section 8, bug 2); importing `s3.ts` for a type would have pulled
 * the S3 client into `lib/tenancy/crypto.ts`.
 */

/**
 * Whose AWS resource failed.
 *
 * "customer" means one of the resources in the connected account: the findings bucket, an agent
 * Lambda, an EventBridge rule, a cross-account role. Their role or trust policy is the thing to
 * check, and that is what the error surfaces say.
 *
 * "platform" means the dashboard's own. The control-plane KMS key is the live case: the install's
 * stack grants the dashboard's own role kms:Encrypt/kms:Decrypt on it, so when it is disabled or
 * the grant is removed, the connected account is perfectly healthy and telling the customer to
 * audit its IAM is both unactionable and untrue. Renderers branch on this to say the problem is
 * the dashboard's, not the connected account's.
 */
export type AwsAccessOrigin = "customer" | "platform";

export class AwsAccessError extends Error {
  constructor(
    public readonly resource: string,
    public readonly code: string,
    message: string,
    /** Defaults to "customer" so every throw site that predates the field keeps its meaning. */
    public readonly origin: AwsAccessOrigin = "customer",
  ) {
    super(message);
    this.name = "AwsAccessError";
  }
}

export function asAwsError(err: unknown): { code: string; message: string } {
  if (err && typeof err === "object" && "name" in err) {
    const e = err as { name?: string; message?: string; Code?: string };
    return { code: e.name ?? e.Code ?? "UnknownError", message: e.message ?? String(err) };
  }
  return { code: "UnknownError", message: String(err) };
}

/** Wraps any thrown value as an AwsAccessError naming the resource that could not be reached. */
export function asAwsAccessError(
  resource: string,
  err: unknown,
  origin: AwsAccessOrigin = "customer",
): AwsAccessError {
  const { code, message } = asAwsError(err);
  return new AwsAccessError(resource, code, message, origin);
}
