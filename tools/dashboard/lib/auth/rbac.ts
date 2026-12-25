// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { ROLE_RANK, type Role } from "./roles";
import { Forbidden } from "./errors";
import { resolveTenant } from "@/lib/tenancy/current-tenant";

/** Capability → minimum role (roles are nested, so a linear rank is exact). */
export const CAPABILITIES = {
  read: "viewer",
  suppress: "editor",
  administer: "admin",
} as const satisfies Record<string, Role>;

/** Pure rank check. Throws Forbidden if `actual` is weaker than `min`. */
export function assertRole(actual: Role, min: Role): void {
  if (ROLE_RANK[actual] < ROLE_RANK[min]) {
    throw new Forbidden(`requires ${min}, caller is ${actual}`);
  }
}

/** Enforce that the current caller has at least `min` within their tenant. */
export async function requireRole(min: Role): Promise<void> {
  const { role } = await resolveTenant();
  assertRole(role, min);
}

/**
 * Boolean companion to `requireRole`, for deciding whether to RENDER a control.
 * The server actions still enforce with `requireRole` — this only keeps the UI from
 * offering what the action would refuse. Fail-closed: an unresolvable tenant (no
 * session, no membership) yields false.
 */
export async function hasRole(min: Role): Promise<boolean> {
  try {
    const { role } = await resolveTenant();
    return ROLE_RANK[role] >= ROLE_RANK[min];
  } catch {
    return false;
  }
}
