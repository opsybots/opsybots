// SPDX-License-Identifier: Apache-2.0
import type { Account } from "@/lib/multiaccount/registry";
import type { AccountInput } from "./accounts-repo";

/** Map a parsed OPSYBOTS_ACCOUNTS entry to a repo create() input. */
export function accountToInput(a: Account): AccountInput {
  return {
    accountId: a.accountId,
    label: a.label,
    roleArn: a.roleArn,
    externalId: a.externalId,
    region: a.region,
    resourcePrefix: a.resourcePrefix,
    bucket: a.bucket,
  };
}
