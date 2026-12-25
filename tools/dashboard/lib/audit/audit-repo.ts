// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { createHash } from "node:crypto";
import { and, desc, eq, inArray, isNull, like, lt, not, or } from "drizzle-orm";
import { auditEvents, memberships } from "@/lib/tenancy/schema";
import { getDb, type TenancyDb } from "@/lib/tenancy/db";
import type { AuditAction, AuditOutcome, AuditTargetType } from "./actions";
import { POSTURE_PREFIXES, type ActivityCategory, type ActivityCursor } from "./activity-view";

export interface AuditEntry {
  tenantId: string | null;
  actorUserId: string | null;
  actorEmail: string;
  actorRole: string | null;
  action: AuditAction;
  outcome: AuditOutcome;
  targetType?: AuditTargetType | null;
  targetId?: string | null;
  targetLabel?: string | null;
  detail: Record<string, unknown>;
  sourceIp?: string | null;
}

/**
 * Hard bound on the free-text identity/target columns, applied at write time.
 *
 * `targetId` and `targetLabel` carry values that reach a call site straight from the client, and
 * the gate records a DENIAL before anything has parsed them, so the lowest-privileged member of a
 * workspace can drive arbitrary text into these columns just by being refused.
 *
 * `actorEmail` widens that same threat model to anyone on the internet, not just a member of a
 * workspace: `recordAuthEvent` (lib/audit/auth-events.ts) writes it straight from an
 * unauthenticated login form (`String(formData.get("email")).trim()`), before any session exists
 * at all. An anonymous POST to `signInAction` with an oversized `email` field and any password is
 * rejected by Cognito, hits the catch, and would otherwise insert the whole field. The sign-in rate
 * limit bounds how often; this bounds how much.
 *
 * All three are unbounded `text` in Postgres, and `audit_events` is enforced append-only with no
 * reclamation short of the retention prune, so an unbounded write is both amplification and a
 * log-forging surface in a table we show to customers.
 *
 * Truncating rather than rejecting is deliberate: both `auditedGate` and `recordAuthEvent` record
 * on a best-effort path that must never turn a permission check, or a login attempt, into a 500,
 * so a value that is too long has to be shortened, not refused. 256 characters comfortably fits
 * every real id, label and email address the catalog produces (a uuid, an AWS account id, an
 * agent id, an email address).
 */
export const AUDIT_TARGET_MAX = 256;

const cap = (v: string | null | undefined): string | null =>
  v == null ? null : v.slice(0, AUDIT_TARGET_MAX);

const capRequired = (v: string): string => v.slice(0, AUDIT_TARGET_MAX);

/**
 * Hard bound on the SERIALIZED size of `detail`, the fourth and last user-influenced column.
 *
 * `detail` is `jsonb`, so bounding its key count would prove nothing: one key holding a megabyte
 * costs the same as a thousand small ones. What has to be bounded is what Postgres actually
 * stores, which is the serialized document.
 *
 * Without a bound it would be reachable. `addMember` (app/(app)/members/actions.ts) writes the ATTEMPTED address
 * into `detail` on every refusal recorded through `failed`, and `AddMemberInput`'s
 * `z.string().email()` carries no `.max()`, so an admin can write an arbitrarily long address into
 * this table on every refused Add (Cognito rejecting an oversized address is enough). Same table
 * as the other three: UPDATE revoked, no reclamation short of the 365-day prune.
 *
 * 4096 is generous against every `detail` the v1 catalog composes (the largest is a handful of short
 * scalars) while still being a bound. Two stages, and both matter:
 *
 *  1. Every top-level STRING value is capped at `AUDIT_TARGET_MAX`, the same bound `targetLabel`
 *     gets, because that is what the reachable vector actually is: an email in a value slot. A
 *     2000-character address serializes well under 4096, so the whole-document bound alone would
 *     not catch it.
 *  2. If the document still serializes past `AUDIT_DETAIL_MAX`, it is REPLACED by a marker naming
 *     its original size. Nested objects, arrays and huge key counts all land here. Replacing rather
 *     than attempting a structural trim keeps the bound total: there is no shape that slips past it.
 *
 * Truncating rather than rejecting, for the same reason as AUDIT_TARGET_MAX: these writes sit on
 * best-effort paths that must never turn a permission check or a login into a 500.
 */
export const AUDIT_DETAIL_MAX = 4096;

function capDetail(detail: Record<string, unknown>): Record<string, unknown> {
  const capped: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(detail)) {
    capped[k] = typeof v === "string" ? v.slice(0, AUDIT_TARGET_MAX) : v;
  }
  let json: string;
  try {
    json = JSON.stringify(capped) ?? "";
  } catch {
    // A circular reference or a bigint. Nothing in the catalog composes one, but a `detail` that
    // cannot be serialized would otherwise fail the INSERT itself, on a path that must not throw.
    return { audit_detail_unserializable: true };
  }
  if (json.length <= AUDIT_DETAIL_MAX) return capped;
  return { audit_detail_truncated: true, audit_detail_length: json.length };
}

export interface AuditEvent extends AuditEntry {
  id: string;
  createdAt: Date;
}

/**
 * Options for listForTenantWithAuth. `before` carries the FULL (createdAt, id) tuple rather than
 * a bare instant, because the query orders by (created_at desc, id desc): a cursor made of only
 * createdAt would silently skip any row sharing the boundary row's exact timestamp. Filters are
 * applied in SQL, before LIMIT, precisely so a filtered view can still page (see buildActivityView
 * in activity-view.ts for why this cannot live there instead).
 */
export interface TenantActivityOpts {
  limit: number;
  before?: ActivityCursor;
  outcome?: AuditOutcome;
  category?: ActivityCategory;
  actorEmail?: string;
  /**
   * Also include EVERY untenanted row, not only those of this tenant's members: sign-in attempts
   * whose email matched no user. Set by the activity page and its export, because an install has one
   * organization, so these rows would otherwise be visible to nobody (customer-edition spec 4.9).
   * Unset or false lists only this tenant's own rows and its members' sign-ins.
   */
  includeUntenanted?: boolean;
}

/** SQL form of categoryOf's rule, built from the SAME POSTURE_PREFIXES array `categoryOf` reads,
 *  so the JS-side classification and this predicate cannot drift apart. */
function categoryCondition(category: ActivityCategory) {
  // POSTURE_PREFIXES is a fixed non-empty literal array, so `or` always receives at least one
  // condition here; the `!` reflects that, not an assumption drizzle can express in its own types.
  const posture = or(...POSTURE_PREFIXES.map((p) => like(auditEvents.action, `${p}%`)))!;
  return category === "posture" ? posture : not(posture);
}

function toEvent(r: typeof auditEvents.$inferSelect): AuditEvent {
  return {
    id: r.id,
    tenantId: r.tenantId,
    actorUserId: r.actorUserId,
    actorEmail: r.actorEmail,
    actorRole: r.actorRole,
    action: r.action as AuditAction,
    outcome: r.outcome as AuditOutcome,
    targetType: r.targetType as AuditTargetType | null,
    targetId: r.targetId,
    targetLabel: r.targetLabel,
    detail: r.detail as Record<string, unknown>,
    sourceIp: r.sourceIp,
    createdAt: r.createdAt,
  };
}

/** A stable version 8 uuid from a key: the first 16 bytes of its SHA-256, version and variant set. */
function idForKey(key: string): string {
  const b = createHash("sha256").update(key).digest().subarray(0, 16);
  b[6] = (b[6]! & 0x0f) | 0x80;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** The bounded row for an entry. Every writer goes through this, so no column is unbounded. */
function toRow(entry: AuditEntry) {
  return {
    tenantId: entry.tenantId,
    actorUserId: entry.actorUserId,
    // Bounded here, at the single chokepoint every writer goes through, rather than at the
    // ~20 call sites. See AUDIT_TARGET_MAX: actorEmail is attacker-supplied and unauthenticated
    // on the recordAuthEvent path, so it is bounded the same way as the target columns below.
    actorEmail: capRequired(entry.actorEmail),
    actorRole: entry.actorRole,
    action: entry.action,
    outcome: entry.outcome,
    targetType: entry.targetType ?? null,
    targetId: cap(entry.targetId),
    targetLabel: cap(entry.targetLabel),
    // Bounded here too. See AUDIT_DETAIL_MAX: `detail` is the fourth user-influenced column
    // and was the one with no write-time bound at all.
    detail: capDetail(entry.detail),
    sourceIp: entry.sourceIp ?? null,
  };
}

export function makeAuditRepo(deps: { db: TenancyDb }) {
  const { db } = deps;
  return {
    async record(entry: AuditEntry): Promise<void> {
      await db.insert(auditEvents).values(toRow(entry));
    },

    /**
     * Record `entry` unless a row for `key` already exists. The row id is derived from the key (a
     * version 8 uuid over its SHA-256), so the primary key is the whole mechanism: a second write
     * with the same key conflicts and is dropped. Aurora DSQL has no advisory locks and checks
     * conflicts optimistically, so a lookup first would not be safe, and this needs none.
     */
    async recordOnce(key: string, entry: AuditEntry): Promise<void> {
      await db
        .insert(auditEvents)
        .values({ id: idForKey(key), ...toRow(entry) })
        .onConflictDoNothing({ target: auditEvents.id });
    },

    /**
     * A tenant's own rows PLUS the untenanted auth rows belonging to its current members.
     *
     * Auth events carry no tenant (spec section 8.1), so they are reached by joining memberships
     * on actor_user_id. A failed login whose email matched no user has actor_user_id NULL and is
     * therefore unreachable here, which is what keeps probed addresses out of a tenant's view
     * unless `includeUntenanted` is set.
     *
     * `includeUntenanted` widens the untenanted half to every untenanted row. It changes only WHICH
     * rows qualify: the ordering, the (createdAt, id) cursor and the three filters below sit in the
     * same WHERE over the widened set, so a page boundary can fall between a tenant row and an
     * untenanted one without skipping or repeating either.
     */
    async listForTenantWithAuth(tenantId: string, opts: TenantActivityOpts): Promise<AuditEvent[]> {
      const memberIds = db
        .select({ id: memberships.userId })
        .from(memberships)
        .where(eq(memberships.tenantId, tenantId));

      const scope = opts.includeUntenanted
        ? or(eq(auditEvents.tenantId, tenantId), isNull(auditEvents.tenantId))
        : or(
            eq(auditEvents.tenantId, tenantId),
            and(isNull(auditEvents.tenantId), inArray(auditEvents.actorUserId, memberIds)),
          );

      // Tuple comparison matching the (created_at desc, id desc) ordering below: a bare
      // `createdAt < before` would silently skip any row sharing the boundary row's exact
      // timestamp, the wrong direction for an append-only audit log (spec section 8.3).
      const cursor = opts.before
        ? or(
            lt(auditEvents.createdAt, opts.before.createdAt),
            and(eq(auditEvents.createdAt, opts.before.createdAt), lt(auditEvents.id, opts.before.id)),
          )
        : undefined;

      const where = and(
        scope,
        cursor,
        opts.outcome ? eq(auditEvents.outcome, opts.outcome) : undefined,
        opts.category ? categoryCondition(opts.category) : undefined,
        opts.actorEmail ? eq(auditEvents.actorEmail, opts.actorEmail) : undefined,
      );

      const rows = await db
        .select()
        .from(auditEvents)
        .where(where)
        .orderBy(desc(auditEvents.createdAt), desc(auditEvents.id))
        .limit(opts.limit);
      return rows.map(toEvent);
    },
  };
}

export type AuditRepo = ReturnType<typeof makeAuditRepo>;

export function getAuditRepo(): AuditRepo {
  return makeAuditRepo({ db: getDb() });
}
