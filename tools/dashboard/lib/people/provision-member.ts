// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { and, eq } from "drizzle-orm";
import { withTx, type TenancyDb } from "@/lib/tenancy/db";
import { users, memberships } from "@/lib/tenancy/schema";
import { makeScopesRepo } from "@/lib/tenancy/scopes-repo";
import { assertScopeAllowed } from "@/app/(app)/members/scope-core";
import type { Role } from "@/lib/auth/roles";
import type { CognitoAdmin } from "./cognito-admin";

export interface ProvisionInput {
  tenantId: string;
  /** Normalized (trimmed, lower-cased) inside. */
  email: string;
  role: Role;
  name?: string | null;
  /** 12-digit AWS account ids. null or undefined means unscoped (every account in the tenant). */
  scopeAccountIds?: string[] | null;
}

export interface ProvisionResult {
  userId: string;
  membershipId: string;
  loginCreated: boolean;
  membershipCreated: boolean;
  /** null when the membership is new. */
  previousRole: Role | null;
}

/**
 * The Cognito step failed, so nothing was written to the database. The SDK error is the `cause`;
 * addMember reads its name to tell the admin what went wrong.
 */
export class LoginCreateError extends Error {
  constructor(cause: unknown) {
    super(
      `could not create or read the Cognito login (${cause instanceof Error ? cause.name : "unknown error"})`,
      { cause },
    );
    this.name = "LoginCreateError";
  }
}

/**
 * Give one person a login and a membership in one tenant, or bring an existing one to exactly
 * what `input` says. Shared by the customer edition's Add member (app/(app)/members/actions.ts) and
 * the install bootstrap (lib/install/bootstrap.ts), so the two cannot drift.
 *
 * Order, and why:
 *   1. D2 first (an admin can never be scoped), before Cognito above all, so a refused request
 *      leaves no login behind and no temporary-password email in anyone's inbox (spec 4.5 step 1).
 *   2. The Cognito login, OUTSIDE any transaction. A DSQL withTx re-runs its callback on a
 *      conflict, and an email cannot be un-sent (a withTx callback never performs a side
 *      effect outside the database).
 *   3. ONE withTx for the users row, the membership, its grants and `onWritten` (the caller's
 *      audit row), so a reader never sees a membership without its scope and the log never
 *      disagrees with the data.
 *
 * The membership is written inline, rather than through
 * MembershipsRepo.add(), which opens its own withTx: a transaction nested on a transaction handle
 * needs a SAVEPOINT, which DSQL does not support. The rule add() enforces is kept here: whatever this
 * makes an admin carries no `scoped` flag and no grant, in the same transaction.
 *
 * The membership ends up exactly as `input` says, role and scope both, whether it was new or not.
 * An Add is an admin's statement of what access this person should have: an unscoped Add of a
 * scoped member widens them, and an admin Add clears any scope.
 */
export async function provisionMember(
  deps: {
    db: TenancyDb;
    cognito: CognitoAdmin;
    /** Runs inside the same transaction as the membership write, so an audit row commits with it. */
    onWritten?: (tx: TenancyDb, result: ProvisionResult) => Promise<void>;
  },
  input: ProvisionInput,
): Promise<ProvisionResult> {
  const email = input.email.trim().toLowerCase();
  const scoped = input.scopeAccountIds != null;
  assertScopeAllowed(input.role, scoped);

  let login: { sub: string; created: boolean };
  try {
    login = await deps.cognito.createLogin(email);
  } catch (e) {
    throw new LoginCreateError(e);
  }

  return withTx(async (tx) => {
    /**
     * Keyed by EMAIL, not by the Cognito sub, and the sub is rewritten. users.email is unique, and
     * Remove keeps the users row (so the activity log's rows keep their actor), so a person who is
     * removed and later added again gets a new Cognito login with a NEW sub while their old row is
     * still here. Upserting on email reuses that row and points it at the new sub, which keeps
     * their whole history on one row; upserting on the sub would try to insert a second row and
     * fail on the unique email. Every users row in the customer edition is written here,
     * lower-cased, so the email is a dependable key.
     */
    const [user] = await tx
      .insert(users)
      .values({ cognitoSub: login.sub, email, name: input.name ?? null })
      .onConflictDoUpdate({
        target: users.email,
        // A stored display name is the person's own; only an explicit name replaces it.
        set: input.name != null ? { cognitoSub: login.sub, name: input.name } : { cognitoSub: login.sub },
      })
      .returning({ id: users.id });

    const [existing] = await tx
      .select({ role: memberships.role })
      .from(memberships)
      .where(and(eq(memberships.userId, user!.id), eq(memberships.tenantId, input.tenantId)));

    // `scoped` is false for every admin here: assertScopeAllowed above refused the other case.
    const [membership] = await tx
      .insert(memberships)
      .values({ userId: user!.id, tenantId: input.tenantId, role: input.role, scoped })
      .onConflictDoUpdate({
        target: [memberships.userId, memberships.tenantId],
        set: { role: input.role, scoped },
      })
      .returning({ id: memberships.id });

    // The grant set is replaced in every case, not only for a scoped input, so an admin or unscoped
    // result keeps no grant from before. resolveAccountUuids drops any account id this tenant does
    // not own: the same tenant filter the per-member scope control uses.
    const scopes = makeScopesRepo({ db: tx });
    const granted = scoped
      ? await scopes.resolveAccountUuids(input.tenantId, input.scopeAccountIds ?? [])
      : [];
    await scopes.replaceForMembership(membership!.id, granted);

    const result: ProvisionResult = {
      userId: user!.id,
      membershipId: membership!.id,
      loginCreated: login.created,
      membershipCreated: existing === undefined,
      previousRole: existing?.role ?? null,
    };
    await deps.onWritten?.(tx, result);
    return result;
  }, deps.db);
}
