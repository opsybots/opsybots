// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { AccountsRepo } from "@/lib/tenancy/accounts-repo";
import type { TenantContext } from "@/lib/tenancy/current-tenant";
import type { Role } from "@/lib/auth/roles";
import type { AccountContext } from "@/lib/aws/client";
import { contextForAccount } from "@/lib/multiaccount/context";
import { ToolError } from "./tool-error";
import { cmp } from "./text";

/** Who is calling a tool, and through which client. */
export interface Caller {
  tenant: TenantContext;
  clientId: string;
  sourceIp: string | null;
}

export type AccountState = "connected" | "not_finished" | "disconnected" | "disconnecting";

const STATE: Record<string, AccountState> = {
  active: "connected",
  pending: "not_finished",
  disabled: "disconnected",
  tearing_down: "disconnecting",
  disconnecting: "disconnecting",
};

/** The sentence for a visible account that cannot be read, after "OpsyBots cannot read account <id>: ". */
const CANNOT_READ: Record<Exclude<AccountState, "connected">, string> = {
  disconnected:
    "it is disconnected. Nothing can be said about its findings until it is connected again on the Accounts page.",
  not_finished:
    "its connection is not finished. Nothing can be said about its findings until it is finished on the Accounts page.",
  disconnecting: "it is being disconnected. Nothing can be said about its findings.",
};

function stateOf(status: string): AccountState {
  // An unknown status is not one we can read, so it never reads as connected.
  return STATE[status] ?? "disconnected";
}

export async function listAccounts(
  caller: Caller,
  repo: AccountsRepo,
): Promise<{
  signed_in_as: string;
  role: Role;
  accounts: { id: string; label: string; state: AccountState }[];
}> {
  const { tenantId, scope, email, role } = caller.tenant;
  const rows = await repo.listSummariesForTenant(tenantId, scope);
  const accounts = rows
    .map((r) => ({ id: r.accountId, label: r.label, state: stateOf(r.status) }))
    .sort((a, b) => cmp(a.label, b.label) || cmp(a.id, b.id));
  return { signed_in_as: email, role, accounts };
}

export interface OpenedAccount {
  id: string;
  label: string;
  /** The agents turned on for this account, or null when the account does not say. */
  enabledAgents: string[] | null;
  ctx: AccountContext;
}

/**
 * Opens one account the login may read. An account it may not see, another organization's and one
 * that does not exist all get the same sentence, so the answer never says which of the three it is.
 * A visible account that cannot be read is said to be unreadable, with the reason.
 */
export async function openAccount(
  caller: Caller,
  accountId: string,
  repo: AccountsRepo,
): Promise<OpenedAccount> {
  const { tenantId, scope } = caller.tenant;
  // A decrypt failure here is let through on purpose: it is not a fact about the caller's request.
  const account = await repo.getForTenant(tenantId, accountId, scope);
  const summary = (await repo.listSummariesForTenant(tenantId, scope)).find(
    (s) => s.accountId === accountId,
  );
  if (account && summary) {
    return {
      id: account.accountId,
      label: summary.label,
      enabledAgents: summary.enabledAgents,
      ctx: contextForAccount(account),
    };
  }
  const state = summary ? stateOf(summary.status) : null;
  if (state && state !== "connected") {
    throw new ToolError(`OpsyBots cannot read account ${accountId}: ${CANNOT_READ[state]}`);
  }
  throw new ToolError(
    `No account ${accountId} is available to this login. Call list_accounts to see the ones that are.`,
  );
}
