// SPDX-License-Identifier: Apache-2.0
/** Within-tenant roles, ordered low→high. Shared by the DB enum and RBAC. */
export const ROLES = ["viewer", "editor", "admin"] as const;
export type Role = (typeof ROLES)[number];

/** Higher rank ⊇ lower rank (admin ⊇ editor ⊇ viewer). */
export const ROLE_RANK: Record<Role, number> = { viewer: 0, editor: 1, admin: 2 };
