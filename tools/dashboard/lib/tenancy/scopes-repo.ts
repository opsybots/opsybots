// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { and, eq, inArray } from "drizzle-orm";
import { getDb, type TenancyDb } from "./db";
import { connectedAccounts, membershipAccountScopes } from "./schema";

export function makeScopesRepo(deps: { db: TenancyDb }) {
  const { db } = deps;
  return {
    /**
     * The 12-digit AWS account ids this membership is granted. Joins through
     * connected_accounts because the grant stores the row's uuid, while every caller
     * (the switcher, resolveContext, the repo filters) speaks in account ids.
     */
    async listAccountIdsForMembership(membershipId: string): Promise<string[]> {
      const rows = await db
        .select({ accountId: connectedAccounts.accountId })
        .from(membershipAccountScopes)
        .innerJoin(
          connectedAccounts,
          eq(connectedAccounts.id, membershipAccountScopes.connectedAccountId),
        )
        .where(eq(membershipAccountScopes.membershipId, membershipId));
      return rows.map((r) => r.accountId);
    },

    /**
     * Replace this membership's whole grant set. Delete-then-insert rather than a diff: the
     * set is small, the caller always knows the full desired state, and a diff would need its
     * own correctness argument for no benefit.
     *
     * NOT transactional on its own. Callers that must not produce a half-written state wrap
     * this together with their own writes; see setMemberScope and the promotion path.
     */
    async replaceForMembership(membershipId: string, connectedAccountIds: string[]): Promise<void> {
      await db
        .delete(membershipAccountScopes)
        .where(eq(membershipAccountScopes.membershipId, membershipId));
      if (connectedAccountIds.length === 0) return;
      await db
        .insert(membershipAccountScopes)
        .values(connectedAccountIds.map((id) => ({ membershipId, connectedAccountId: id })));
    },

    /**
     * Translate a tenant's 12-digit account ids into connected_accounts uuids, DROPPING any that
     * the tenant does not own. The tenant predicate is the security half: it is what stops a
     * hand-posted form from granting a scope over another tenant's account.
     *
     * Silently dropping rather than throwing is deliberate: an account disconnected between the
     * page render and the submit must narrow the resulting access, never fail the request.
     */
    async resolveAccountUuids(tenantId: string, accountIds: string[]): Promise<string[]> {
      if (accountIds.length === 0) return [];
      const rows = await db
        .select({ id: connectedAccounts.id })
        .from(connectedAccounts)
        .where(
          and(
            eq(connectedAccounts.tenantId, tenantId),
            inArray(connectedAccounts.accountId, accountIds),
          ),
        );
      return rows.map((r) => r.id);
    },
  };
}

export type ScopesRepo = ReturnType<typeof makeScopesRepo>;

export function getScopesRepo(): ScopesRepo {
  return makeScopesRepo({ db: getDb() });
}
