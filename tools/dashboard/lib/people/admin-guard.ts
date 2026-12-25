// SPDX-License-Identifier: Apache-2.0
/** True iff this change would leave the tenant with zero admins. */
export function wouldOrphanAdmins(p: {
  adminCount: number;
  targetIsAdmin: boolean;
  staysAdmin: boolean;
}): boolean {
  if (!p.targetIsAdmin || p.staysAdmin) return false;
  return p.adminCount <= 1;
}
