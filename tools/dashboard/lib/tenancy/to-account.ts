// SPDX-License-Identifier: Apache-2.0
import type { InferSelectModel } from "drizzle-orm";
import type { connectedAccounts } from "./schema";
import type { Account } from "@/lib/multiaccount/registry";

export type ConnectedAccountRow = InferSelectModel<typeof connectedAccounts>;

/**
 * Map a connected_accounts row + its already-decrypted ExternalId to the `Account`
 * shape consumed by `contextForAccount`. `bucket` stays `undefined` when unset so
 * `contextForAccount` applies its `${resourcePrefix}-agent-findings` default.
 */
export function rowToAccount(row: ConnectedAccountRow, externalId: string): Account {
  return {
    accountId: row.accountId,
    label: row.label,
    roleArn: row.roleArn,
    externalId,
    region: row.region,
    resourcePrefix: row.resourcePrefix,
    bucket: row.bucket ?? undefined,
    // Carried so the footprint page's stack gate can tell "no stack governs this account" apart
    // from "not found", see NO_STACK_REASON in lib/footprint/reconcile.ts.
    stackName: row.stackName,
    managedByStack: row.managedByStack,
  };
}
