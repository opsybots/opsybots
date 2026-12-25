// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { redirect } from "next/navigation";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { NoAccessError } from "@/lib/auth/errors";

/**
 * Hard access gate: a signed-in user who is not a member of the install's organization
 * (NoAccessError) goes to /no-access. The (app) layout calls it for every page.
 *
 * Every (app) server action calls it too, and must. Next runs a Server Action BEFORE any layout
 * renders, so the layout's call cannot stop a direct one. Every action that reads findings or acts
 * on AWS gates itself with this, and so does every other mutating action except the people, scope
 * and settings actions and the account selector, which check the role or the session on their own
 * (customer-edition spec 4.3 lists them). membership.test.ts calls every action as an outsider.
 *
 * It answers one question, membership. It is deliberately not part of `requireRole`, which answers
 * another.
 */
export async function requireTenantAccess(): Promise<void> {
  try {
    await resolveTenant();
  } catch (e) {
    if (e instanceof NoAccessError) redirect("/no-access");
    throw e; // NEXT_REDIRECT and anything else propagate unchanged
  }
}
