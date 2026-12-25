// SPDX-License-Identifier: Apache-2.0
import { makeAccountsRepo } from "@/lib/tenancy/accounts-repo";
import type { SecretCrypto } from "@/lib/tenancy/crypto";
import type { TenancyDb } from "@/lib/tenancy/db";
import { makeAuditRepo } from "@/lib/audit/audit-repo";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";
import { INSTALL_ACTOR } from "./bootstrap";
import type { CfnEvent } from "./cfn";
import { INSTALL_TENANT_ID } from "./constants";
import { accountOfStackArn, registrationFor, type ThisAccount } from "./this-account";

/**
 * The Install step's account work: register the dashboard stack's own account (parsed), or clear the
 * stack's marker on it (null). The log names no account.
 */
export async function registerThisAccount(
  deps: { db: TenancyDb; crypto: SecretCrypto; region: string; log: (message: string) => void },
  event: CfnEvent,
  parsed: ThisAccount | null,
): Promise<void> {
  const accounts = makeAccountsRepo({ db: deps.db, crypto: deps.crypto });
  if (parsed === null) {
    const cleared = await accounts.clearStackManaged(INSTALL_TENANT_ID, accountOfStackArn(event.StackId), event.StackId);
    deps.log(cleared ? "this account is no longer managed by the stack" : "this account had no stack marker to clear");
    return;
  }
  const input = registrationFor(parsed, { region: deps.region, dashboardStackId: event.StackId });
  const outcome = await accounts.upsertStackManaged(INSTALL_TENANT_ID, input);
  if (outcome === "created") {
    await makeAuditRepo({ db: deps.db }).record({
      tenantId: INSTALL_TENANT_ID,
      actorUserId: null,
      actorEmail: INSTALL_ACTOR,
      actorRole: null,
      action: AUDIT_ACTIONS.accountConnected,
      outcome: "success",
      targetType: "connected_account",
      targetId: input.accountId,
      targetLabel: input.label,
      detail: { via: "install" },
      sourceIp: null,
    });
  }
  deps.log(`this account was ${outcome} and is managed by the stack`);
}
