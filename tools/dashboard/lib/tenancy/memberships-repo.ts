// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { and, count, eq, exists, or, sql } from "drizzle-orm";
import { getDb, withTx, type TenancyDb } from "./db";
import { memberships, users, membershipAccountScopes, connectedAccounts } from "./schema";
import type { Role } from "@/lib/auth/roles";

export interface MemberRow {
  membershipId: string;
  userId: string;
  email: string;
  name: string | null;
  role: Role;
  scoped: boolean;
  createdAt: Date;
}

export interface RecipientRow {
  userId: string;
  email: string;
  unsubscribeToken: string;
}

/**
 * unsubscribe_token is a uuid COLUMN, so comparing it to a non-uuid string makes Postgres raise
 * "invalid input syntax for type uuid" rather than simply not matching. Both token-keyed methods
 * below take their argument straight from a URL path segment, where a truncated or hand-typed link
 * is ordinary, so guard rather than letting a bad link 500 the route. A non-uuid can never match a
 * uuid column, so short-circuiting to the not-found answer is exactly equivalent (#188).
 */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * D2's other half: whatever WRITE just gave a membership the `admin` role, its grant rows must
 * not survive alongside it (an admin manages memberships, so a scoped admin could widen their own
 * scope). `writeRole` and `add` below both call this, rather than each re-deriving the rule:
 * `add`'s upsert can promote an existing (possibly scoped) member to admin exactly like
 * `writeRole` can, so it needs the identical clearing, not a second copy of it. The clearing
 * commits with the role write only inside a transaction: `add` opens its own, while `writeRole` is
 * NOT transactional on its own, so its caller has to run it on its own `tx` inside a `withTx`.
 */
async function clearScopeGrantsIfAdmin(
  tx: TenancyDb,
  membershipId: string,
  role: Role,
): Promise<void> {
  if (role !== "admin") return;
  await tx
    .delete(membershipAccountScopes)
    .where(eq(membershipAccountScopes.membershipId, membershipId));
}

export function makeMembershipsRepo(deps: { db: TenancyDb }) {
  const { db } = deps;
  return {
    /** Opens its own transaction; must be called with a root db, never a transaction handle (see writeRole's doc comment). */
    async add(userId: string, tenantId: string, role: Role) {
      return withTx(async (tx) => {
        const rows = await tx
          .insert(memberships)
          .values({ userId, tenantId, role })
          .onConflictDoUpdate({
            target: [memberships.userId, memberships.tenantId],
            // Same reasoning as writeRole: an upsert can just as well be a PROMOTION of an
            // existing (possibly scoped) membership to admin, so it must clear `scoped` too, not
            // only set the role.
            set: role === "admin" ? { role, scoped: false } : { role },
          })
          .returning();
        await clearScopeGrantsIfAdmin(tx, rows[0]!.id, role);
        return rows;
      }, db);
    },

    async countActive(tenantId: string): Promise<number> {
      const [r] = await db
        .select({ n: count() })
        .from(memberships)
        .where(eq(memberships.tenantId, tenantId));
      return Number(r?.n ?? 0);
    },

    async countAdmins(tenantId: string): Promise<number> {
      const [r] = await db
        .select({ n: count() })
        .from(memberships)
        .where(and(eq(memberships.tenantId, tenantId), eq(memberships.role, "admin")));
      return Number(r?.n ?? 0);
    },

    async listForTenant(tenantId: string): Promise<MemberRow[]> {
      const rows = await db
        .select({
          membershipId: memberships.id,
          userId: users.id,
          email: users.email,
          name: users.name,
          role: memberships.role,
          scoped: memberships.scoped,
          createdAt: memberships.createdAt,
        })
        .from(memberships)
        .innerJoin(users, eq(users.id, memberships.userId))
        .where(eq(memberships.tenantId, tenantId));
      return rows as MemberRow[];
    },

    /**
     * Weekly-email recipients for ONE account (SF-07): members who have not opted out, and who
     * are either unscoped or hold a grant for this account.
     *
     * This replaced listWeeklyEmailRecipients(tenantId) in the delivery path. That query returned
     * every member of the tenant, so once scoping existed it would have emailed a scoped member a
     * weekly brief for an account they cannot open in the app. Do not reintroduce a tenant-wide
     * recipient query in a per-account loop.
     *
     * Also the query an assignee picker wants ("who can be assigned a finding in this account"),
     * which is why it is shaped per account rather than folded into the delivery module.
     */
    async listMembersForAccount(tenantId: string, accountId: string): Promise<RecipientRow[]> {
      const rows = await db
        .select({
          userId: users.id,
          email: users.email,
          unsubscribeToken: memberships.unsubscribeToken,
        })
        .from(memberships)
        .innerJoin(users, eq(users.id, memberships.userId))
        .where(
          and(
            eq(memberships.tenantId, tenantId),
            eq(memberships.weeklyEmail, true),
            or(
              eq(memberships.scoped, false),
              exists(
                db
                  .select({ one: sql`1` })
                  .from(membershipAccountScopes)
                  .innerJoin(
                    connectedAccounts,
                    eq(connectedAccounts.id, membershipAccountScopes.connectedAccountId),
                  )
                  .where(
                    and(
                      eq(membershipAccountScopes.membershipId, memberships.id),
                      eq(connectedAccounts.accountId, accountId),
                      eq(connectedAccounts.tenantId, tenantId),
                    ),
                  ),
              ),
            ),
          ),
        );
      return rows as RecipientRow[];
    },

    async getWeeklyEmail(userId: string, tenantId: string): Promise<boolean> {
      const [r] = await db
        .select({ v: memberships.weeklyEmail })
        .from(memberships)
        .where(and(eq(memberships.userId, userId), eq(memberships.tenantId, tenantId)));
      return r?.v ?? false;
    },

    async setWeeklyEmail(userId: string, tenantId: string, enabled: boolean): Promise<void> {
      await db
        .update(memberships)
        .set({ weeklyEmail: enabled })
        .where(and(eq(memberships.userId, userId), eq(memberships.tenantId, tenantId)));
    },

    async setWeeklyEmailByToken(unsubscribeToken: string): Promise<boolean> {
      if (!UUID_RE.test(unsubscribeToken)) return false;
      const rows = await db
        .update(memberships)
        .set({ weeklyEmail: false })
        .where(eq(memberships.unsubscribeToken, unsubscribeToken))
        .returning({ id: memberships.id });
      return rows.length > 0;
    },

    /**
     * Read-only counterpart to setWeeklyEmailByToken, so the unsubscribe page can decide what to
     * render WITHOUT mutating (#188). The returned preference is what lets the page tell "already
     * unsubscribed" apart from "still subscribed"; null means the link is not valid.
     */
    async findByUnsubscribeToken(
      unsubscribeToken: string,
    ): Promise<{ weeklyEmail: boolean } | null> {
      if (!UUID_RE.test(unsubscribeToken)) return null;
      const [row] = await db
        .select({ weeklyEmail: memberships.weeklyEmail })
        .from(memberships)
        .where(eq(memberships.unsubscribeToken, unsubscribeToken));
      return row ?? null;
    },

    /**
     * The member's row plus their email. The email is joined in rather than looked up separately
     * because `removeMember` deletes this row and its audit record has to carry a human label
     * frozen at write time (spec section 5.1), which a foreign key to a deleted row cannot give.
     */
    async getById(membershipId: string) {
      const [r] = await db
        .select({
          id: memberships.id,
          userId: memberships.userId,
          tenantId: memberships.tenantId,
          role: memberships.role,
          // SF-07: added so a caller (setMemberScope) can decide whether the target membership
          // is already scoped without a second query.
          scoped: memberships.scoped,
          email: users.email,
          createdAt: memberships.createdAt,
        })
        .from(memberships)
        .innerJoin(users, eq(users.id, memberships.userId))
        .where(eq(memberships.id, membershipId));
      return r ?? null;
    },

    /**
     * Write a member's role, and clear any scope if the new role is admin (D2: "admin carrying a
     * scope" is an impossible state), WITHOUT opening a transaction of its own: the two statements
     * run on the repo's own `db`, so they can run on a CALLER's transaction handle.
     *
     * NOT transactional on its own. A caller whose role write must commit with other writes
     * (an audit row) runs it as `makeMembershipsRepo({ db: tx }).writeRole(...)` inside its own
     * `withTx`, the same shape `replaceForMembership` documents.
     *
     * A role write inside an existing transaction has to go through this method, never through
     * one that opens its own: the Aurora DSQL adapter rejects a nested `db.transaction()`
     * outright ("This adapter keeps transactions flat: a nested db.transaction() is rejected
     * rather than silently committing the outer transaction."). Bare PGlite hides the same
     * mistake by turning the nested transaction into a SAVEPOINT, which is why no test caught
     * `changeMemberRole` doing exactly that until the DSQL integration suite did; `makeTestDb()`
     * now refuses it the way the adapter does.
     */
    async writeRole(membershipId: string, role: Role): Promise<void> {
      await db
        .update(memberships)
        .set(role === "admin" ? { role, scoped: false } : { role })
        .where(eq(memberships.id, membershipId));
      await clearScopeGrantsIfAdmin(db, membershipId, role);
    },

    /**
     * Set only `memberships.scoped`, leaving role untouched. Used by setMemberScope
     * (app/(app)/members/scope-actions.ts) alongside ScopesRepo.replaceForMembership, both
     * inside the SAME transaction: a reader must never observe scoped=true with stale grants,
     * or scoped=false with grants still attached.
     */
    async setScoped(membershipId: string, scoped: boolean): Promise<void> {
      await db.update(memberships).set({ scoped }).where(eq(memberships.id, membershipId));
    },

    async remove(membershipId: string) {
      await db.delete(memberships).where(eq(memberships.id, membershipId));
    },
  };
}

export type MembershipsRepo = ReturnType<typeof makeMembershipsRepo>;

export function getMembershipsRepo(): MembershipsRepo {
  return makeMembershipsRepo({ db: getDb() });
}
