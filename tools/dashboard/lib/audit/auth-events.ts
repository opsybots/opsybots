// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { users } from "@/lib/tenancy/schema";
import { getDb } from "@/lib/tenancy/db";
import { getAuditRepo, type AuditEntry } from "./audit-repo";
import { currentSourceIp } from "./context";
import { logOpsError, OPS_EVENTS } from "@/lib/observability/ops-event";
import type { AuditAction, AuditOutcome } from "./actions";

export interface AuthEventDeps {
  record(entry: AuditEntry): Promise<void>;
  sourceIp(): Promise<string | null>;
  findUserIdByEmail(email: string): Promise<string | null>;
}

/** Who an event is recorded under when what was typed is not an email address. */
export const NOT_AN_EMAIL = "(not an email address)";

/** What adding a member accepts, so a password with an "@" in it is not mistaken for one. */
const Email = z.string().email();
/** The longest address there is. */
const EMAIL_MAX = 254;

/**
 * Record an authentication event. These are USER-scoped, not tenant-scoped: they happen before a
 * tenant is resolved and a user may belong to several workspaces, so tenant_id stays NULL and the
 * tenant view reaches them by joining memberships on actor_user_id (spec section 8.1).
 *
 * An email that matches no user leaves actor_user_id NULL, which makes the row unreachable from a
 * tenant view on its own. An install has one organization, so its admins are shown those rows too
 * (`includeUntenanted`, customer-edition spec 4.9).
 *
 * Anyone can reach the sign-in form, and admins are shown `actorEmail` as who did it, so what was typed
 * is kept only when it is an email address.
 *
 * NEVER throws. A failure to record must not stop someone signing in.
 */
export async function recordAuthEvent(
  deps: AuthEventDeps,
  input: { email: string; action: AuditAction; outcome: AuditOutcome },
): Promise<void> {
  try {
    const typed = input.email.trim().toLowerCase();
    const email = typed.length <= EMAIL_MAX && Email.safeParse(typed).success ? typed : NOT_AN_EMAIL;
    await deps.record({
      tenantId: null,
      actorUserId: await deps.findUserIdByEmail(email),
      actorEmail: email,
      actorRole: null,
      action: input.action,
      outcome: input.outcome,
      detail: {},
      sourceIp: await deps.sourceIp(),
    });
  } catch (err) {
    logOpsError(OPS_EVENTS.auditWriteFailed, {
      action: input.action,
      error: err instanceof Error ? err.name : "unknown",
    });
  }
}

export const liveAuthEventDeps: AuthEventDeps = {
  record: (e) => getAuditRepo().record(e),
  sourceIp: currentSourceIp,
  async findUserIdByEmail(email) {
    const [u] = await getDb().select().from(users).where(eq(users.email, email));
    return u?.id ?? null;
  },
};
