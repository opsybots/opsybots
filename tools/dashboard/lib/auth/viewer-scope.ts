// SPDX-License-Identifier: Apache-2.0
/**
 * Which connected accounts a caller may see (SF-07).
 *
 * `all` covers two different callers that behave identically in SQL: an unscoped member, and a
 * background job. They are kept distinguishable at the source level by SYSTEM_SCOPE, because the
 * population this design protects is the reader of a future diff.
 */
export type ViewerScope =
  | { kind: "all" }
  | { kind: "accounts"; accountIds: string[] };

/**
 * The scope background work runs under: the sweep, report delivery, anything with no user.
 *
 * Identical to an unscoped member in every query. Named separately so that bypassing scope is a
 * token somebody wrote on purpose, greppable in review, rather than an argument somebody forgot.
 */
export const SYSTEM_SCOPE: ViewerScope = { kind: "all" };

/** May this scope see `accountId` (the 12-digit AWS account id)? */
export function scopeAllows(scope: ViewerScope, accountId: string): boolean {
  return scope.kind === "all" || scope.accountIds.includes(accountId);
}

/**
 * A scoped caller with nothing in their allowlist. Reachable WITHOUT anyone asking for it, by
 * disconnecting the last account a member was scoped to, which is exactly why it must be a
 * representable state rather than an inference. Callers use it to serve the empty context
 * instead of falling through to a tenant-wide default.
 */
export function isEmptyScope(scope: ViewerScope): boolean {
  return scope.kind === "accounts" && scope.accountIds.length === 0;
}
