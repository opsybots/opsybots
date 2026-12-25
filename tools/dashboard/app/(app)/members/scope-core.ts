// SPDX-License-Identifier: Apache-2.0
import { Forbidden } from "@/lib/auth/errors";
import type { Role } from "@/lib/auth/roles";

/**
 * The two collaborators the pure core needs, kept as an interface so `applyMemberScope` can be
 * unit tested without a session or a database (see scope-core.test.ts).
 */
export interface ScopeWriteDeps {
  /** Backed by ScopesRepo.resolveAccountUuids. Returns the connected_accounts uuids the tenant
   *  actually owns, dropping the rest. Same name and semantics on both sides. */
  resolveAccountUuids(accountIds: string[]): Promise<string[]>;
  /** Writes memberships.scoped and the grant set together, in ONE transaction. */
  write(membershipId: string, scoped: boolean, connectedAccountUuids: string[]): Promise<void>;
}

/**
 * Pure core behind `setMemberScope` (scope-actions.ts). Deliberately its OWN module rather than an
 * export of that "use server" file, for two reasons:
 *
 * 1. Next registers every export of a "use server" file as its own callable server-action
 *    endpoint, whether or not the app ever calls it that way. Exporting this pure function from
 *    scope-actions.ts made it one — reachable by an RPC-shaped POST from outside this app, and not
 *    exploitable today only because its sole real argument (`deps`, a bag of functions) is not
 *    RSC-serializable. Splitting it into a plain module removes that surface outright instead of
 *    relying on the argument shape to keep it inert.
 * 2. It lets this module's own test (scope-core.test.ts) exercise D2 and the tenant-ownership
 *    filter with NO session and NO database — the same shape of split `lib/audit/best-effort.ts`
 *    makes off `gate.ts`: `gate.ts`'s real dependency graph pulls in `@/lib/auth/rbac` (and with it
 *    the tenancy database), so a module that imports gate.ts, even transitively, loads all of that;
 *    keeping this one off gate.ts avoids it. Before this split, `applyMemberScope` lived
 *    in scope-actions.ts alongside `setMemberScope`, so scope-actions.ts had to import
 *    `auditedGate`/`recordFor`/`auditBestEffort` with a dynamic `import()` INSIDE `setMemberScope`,
 *    purely so this file's tests could load the module without ever evaluating that static import
 *    graph. Now that the pure core lives here with no dependency on that graph of its own,
 *    scope-actions.ts is free to import `@/lib/audit/gate` statically like every other action file
 *    (see app/(app)/accounts/actions.ts), and its own test (scope-actions.test.ts) mocks
 *    `@/lib/audit/gate` wholesale instead, the same way app/(app)/accounts/access-gate.test.ts
 *    already does for accounts/actions.ts.
 *
 * `Forbidden` here comes from `@/lib/auth/errors`, a plain dependency-free class, so the module's
 * import graph stays free of `@/lib/auth/rbac` and the tenancy database, and no test importing it
 * needs to mock anything to load it. scope-actions.ts imports `Forbidden` from the same place, so
 * the `e instanceof Forbidden` check in `setMemberScope`'s catch block compares against the
 * identical class this throws.
 *
 * D2: an admin membership can NEVER carry a scope. Enforced HERE, not only by hiding the control,
 * because an admin manages memberships and a scoped admin could widen their own scope, which would
 * make scope a display filter rather than a boundary. This is the property a hand-posted form must
 * not be able to route around: nothing upstream of this check (the UI hiding the toggle, or a
 * client-side guard) is load-bearing on its own.
 */
export async function applyMemberScope(
  deps: ScopeWriteDeps,
  member: { membershipId: string; role: Role },
  scoped: boolean,
  accountIds: string[],
): Promise<void> {
  assertScopeAllowed(member.role, scoped);
  // Clearing scope must also clear the grants, so the empty list is passed on purpose rather
  // than the write being skipped.
  const owned = scoped ? await deps.resolveAccountUuids(accountIds) : [];
  await deps.write(member.membershipId, scoped, owned);
}

/**
 * D2's refusal, standalone. An admin Add can never carry a scope either, for
 * the identical reason: an admin manages memberships, so a scoped admin could widen their own
 * scope regardless of which path (Add member or direct edit) put them there. Extracted so
 * addMember can throw the SAME error, rather than re-deriving the rule and risking the two
 * drifting apart. `applyMemberScope` above calls this too, so there is exactly one place D2 is
 * decided.
 */
export function assertScopeAllowed(role: Role, scoped: boolean): void {
  if (scoped && role === "admin") {
    throw new Forbidden("an admin membership cannot be scoped to specific accounts");
  }
}
