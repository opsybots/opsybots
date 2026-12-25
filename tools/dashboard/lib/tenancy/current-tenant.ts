// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { cache } from "react";
import { desc, eq } from "drizzle-orm";
import { memberships, tenants, users } from "./schema";
import { getDb, type TenancyDb } from "./db";
import { getSession } from "@/lib/auth/session";
import { NoAccessError } from "@/lib/auth/errors";
import type { Role } from "@/lib/auth/roles";
import type { ViewerScope } from "@/lib/auth/viewer-scope";
import { makeScopesRepo } from "./scopes-repo";

export interface TenantContext {
  tenantId: string;
  name: string;
  userId: string;
  email: string;
  role: Role;
  scope: ViewerScope;
}

/**
 * Testable core: reads the user, the membership and the scope from an injected db, given the
 * Cognito sub.
 *
 * An install has one organization, so a user has one membership and that is the tenant. There is
 * no selection: no cookie names a tenant, and nothing here chooses between several. If a user ever
 * held more than one membership the newest is used, so the choice is at least stable.
 */
export async function resolveTenantWith(db: TenancyDb, sub: string): Promise<TenantContext> {
  const [u] = await db.select().from(users).where(eq(users.cognitoSub, sub));
  if (!u) throw new NoAccessError("user is not provisioned");

  const [row] = await db
    .select({ membership: memberships, tenant: { id: tenants.id, name: tenants.name } })
    .from(memberships)
    .innerJoin(tenants, eq(tenants.id, memberships.tenantId))
    .where(eq(memberships.userId, u.id))
    .orderBy(desc(memberships.createdAt))
    .limit(1);
  if (!row) throw new NoAccessError("user has no tenant membership");
  const { membership, tenant } = row;

  // One extra query. resolveTenant is cache()-memoized, so this runs once per request no matter
  // how many of the ~24 consumers ask for it.
  const scope: ViewerScope = membership.scoped
    ? {
        kind: "accounts",
        accountIds: await makeScopesRepo({ db }).listAccountIdsForMembership(membership.id),
      }
    : { kind: "all" };

  return {
    tenantId: tenant.id,
    name: tenant.name,
    userId: u.id,
    email: u.email,
    role: membership.role,
    scope,
  };
}

/** Resolve the current tenant from the authenticated session.
 *  Memoized per request: this is called from ~24 modules and a single render would
 *  otherwise repeat the same queries for every one of them. */
export const resolveTenant = cache(async (): Promise<TenantContext> => {
  const session = await getSession();
  if (!session) throw new NoAccessError("unauthenticated");
  return resolveTenantWith(getDb(), session.sub);
});
