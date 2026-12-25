// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";

export const AccountSchema = z.object({
  accountId: z.string().min(1),
  label: z.string().min(1),
  roleArn: z.string().min(1),
  externalId: z.string().min(1),
  region: z.string().min(1),
  resourcePrefix: z.string().min(1),
  // Optional explicit bucket override; otherwise derived as `${resourcePrefix}-agent-findings`.
  bucket: z.string().min(1).optional(),
  /**
   * The CloudFormation stack name from the connection record, or null when unknown (an account
   * predating migration 0004, or one connected outside the CFN onboarding flow). Optional here, so
   * an env-registry account or a fixture that never had one keeps parsing and keeps typechecking;
   * callers that need the footprint page's tri-state read coalesce a missing value to null (see
   * `FootprintViewInput.stackName`, which is not optional).
   */
  stackName: z.string().nullable().optional(),
  /** The dashboard stack's ARN when this account's agents are that stack's nested stack, else null. */
  managedByStack: z.string().nullable().optional(),
});
export type Account = z.infer<typeof AccountSchema>;

const AccountsSchema = z.array(AccountSchema);

export interface AccountOption {
  accountId: string;
  label: string;
}

/** Parse the raw OPSYBOTS_ACCOUNTS JSON. Empty/undefined → []. Throws on malformed input. */
export function parseAccounts(raw: string | undefined): Account[] {
  if (!raw || raw.trim() === "") return [];
  const json: unknown = JSON.parse(raw);
  return AccountsSchema.parse(json);
}

/** Client-safe projection: id + label only (never roleArn/externalId). */
export function toOption(a: Account): AccountOption {
  return { accountId: a.accountId, label: a.label };
}
