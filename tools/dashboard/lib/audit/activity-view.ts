// SPDX-License-Identifier: Apache-2.0
import type { AuditEvent } from "./audit-repo";
import type { AuditAction, AuditOutcome } from "./actions";

export type ActivityCategory = "access" | "posture";

/**
 * What `buildActivityView` needs beyond the rows. NOT filters: outcome/category/actor filtering
 * moved into the repo's SQL predicate (see the doc comment on `buildActivityView` for why it
 * cannot live here), leaving only the page size and the IP-stripping scope.
 */
export interface ActivityViewOpts {
  limit: number;
  /** "tenant" strips source_ip; "operator" keeps it. See spec section 8.2. The activity page and
   *  its export pass "operator" (customer-edition spec 4.9): with one organization no member has
   *  activity elsewhere for an IP to reveal, and the admin runs the install. */
  scope: "tenant" | "operator";
}

export interface ActivityRow {
  id: string;
  createdAt: Date;
  actorEmail: string;
  action: string;
  outcome: AuditOutcome;
  targetLabel: string | null;
  summary: string;
  sourceIp: string | null;
}

export interface ActivityView {
  rows: ActivityRow[];
  /** Opaque token to pass back as `before` for the next page, or null when this is the last page.
   *  Encodes (createdAt, id) so paging matches the repo's tie-break ordering; see encodeCursor. */
  nextCursor: string | null;
}

/** Posture actions are the ones that change what the agents look at or report. Everything else in
 *  the v1 catalog is access and identity.
 *
 *  This is the single source of the category rule: `categoryOf` below classifies one event in JS
 *  (for presentation), and the repo's SQL category filter is built from this same array (never a
 *  second hardcoded list), so the two cannot drift apart. */
export const POSTURE_PREFIXES = ["suppression.", "account.", "agent.", "report."];

export function categoryOf(action: string): ActivityCategory {
  return POSTURE_PREFIXES.some((p) => action.startsWith(p)) ? "posture" : "access";
}

// Keyed by AuditAction rather than string: a catalog entry with no verb here is a compile error,
// not a silent `?? e.action` fallback rendering a raw "noun.verb_past_tense" identifier to a
// customer. This is enforced at the type level rather than by a runtime test in
// coverage.test.ts (the drift gate) because a missing key here fails EVERY build, immediately,
// at the exact line that needs an entry, rather than waiting for a test run to name it.
const VERBS: Record<AuditAction, string> = {
  "member.role_changed": "changed the role of",
  "member.scope_changed": "changed the account scope of",
  "member.removed": "removed",
  "member.added": "added",
  "member.login_resent": "resent the sign-in email to",
  "member.password_reset": "reset the password of",
  "license.installed": "installed a license for",
  "auth.login_succeeded": "signed in",
  "auth.login_failed": "failed to sign in",
  "auth.mfa_enrolled": "enabled two-factor authentication",
  "auth.mfa_disabled": "disabled two-factor authentication",
  "auth.password_changed": "changed their password",
  "profile.name_changed": "changed their display name",
  "suppression.added": "added a suppression on",
  "suppression.saved": "saved suppressions for",
  "account.renamed": "renamed",
  "account.connected": "connected",
  "account.disconnected": "disconnected",
  "account.teardown_confirmed": "tore down",
  "agent.run_triggered": "ran",
  "agent.paused": "paused",
  "agent.resumed": "resumed",
  "agent.cadence_changed": "changed the schedule for",
  "report.regenerate_requested": "requested a new weekly report for",
  "slack_channel.added": "added the Slack channel",
  "slack_channel.changed": "changed the Slack channel",
  "slack_channel.removed": "removed the Slack channel",
  // Here for the type only: `summarize` words this action itself, so it can name the app.
  "agent_app.read_findings": "used an AI agent to read findings for",
};

// A verb used in place of VERBS when a row has no target label. license.installed's gate call
// (no license pasted yet) and its refusal row (verification failed before a licensee was known),
// both from versions before v2.0.0, carry no target, so "installed a license for" would dangle; this reading stands on its own.
// A refused password reset is the same: the gate records it before the member is looked up.
// The agent.* events recorded their agent with no label until lib/audit/agent-target.ts existed,
// and stored rows are never rewritten, so those older rows read through these.
const UNTARGETED_VERBS: Partial<Record<AuditAction, string>> = {
  "license.installed": "installed a license",
  "member.password_reset": "reset a member's password",
  "agent.run_triggered": "ran an agent",
  "agent.paused": "paused an agent",
  "agent.resumed": "resumed an agent",
  "agent.cadence_changed": "changed the schedule of an agent",
  // Only a denial has no target, and the gate records it before the input is read.
  "slack_channel.added": "tried to change a Slack channel",
  "slack_channel.changed": "tried to change a Slack channel",
  "slack_channel.removed": "tried to change a Slack channel",
};

/** The app named in an agent read's detail, which comes from the database as unknown JSON. */
function appOf(e: AuditEvent): string {
  const app = (e.detail as Record<string, unknown> | null)?.app;
  return typeof app === "string" && app ? app : "an AI agent";
}

function summarize(e: AuditEvent): string {
  const agentRead = e.action === "agent_app.read_findings";
  const verb = agentRead
    ? `used ${appOf(e)} to read findings${e.targetLabel ? " for" : ""}`
    : e.targetLabel
      ? VERBS[e.action] ?? e.action
      : UNTARGETED_VERBS[e.action] ?? VERBS[e.action] ?? e.action;
  const base = e.targetLabel ? `${e.actorEmail} ${verb} ${e.targetLabel}` : `${e.actorEmail} ${verb}`;
  if (e.outcome === "denied") return `${base} (was denied)`;
  if (e.outcome === "failed") return `${base} (did not complete)`;
  return base;
}

export interface ActivityCursor {
  createdAt: Date;
  id: string;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Opaque single-token encoding of the tuple cursor, so callers (the page's URL param, Task 9/10)
 *  carry one string rather than two. `_` is a safe delimiter: neither an ISO instant nor a uuid
 *  ever contains one. */
export function encodeCursor(c: ActivityCursor): string {
  return `${c.createdAt.toISOString()}_${c.id}`;
}

/**
 * Inverse of encodeCursor. Returns null for anything that is not a well-formed cursor rather than
 * throwing, because the input is a query param a person can hand-edit, truncate, or resubmit
 * stale. Two failure modes are guarded explicitly, both documented footguns in this codebase: an
 * invalid Date reaching drizzle's timestamp mapper throws RangeError on `.toISOString()`, and a
 * non-uuid string reaching a uuid column comparison makes Postgres RAISE rather than simply not
 * matching. A caller should treat a null result as "no cursor" (start from the first page).
 */
export function decodeCursor(raw: string): ActivityCursor | null {
  const idx = raw.lastIndexOf("_");
  if (idx <= 0 || idx === raw.length - 1) return null;
  const iso = raw.slice(0, idx);
  const id = raw.slice(idx + 1);
  const createdAt = new Date(iso);
  if (Number.isNaN(createdAt.getTime())) return null;
  if (!UUID_RE.test(id)) return null;
  return { createdAt, id };
}

/**
 * Presentation only: the summary string, scope-based source_ip stripping, and the next-page
 * cursor. Filtering (outcome/category/actorEmail) does NOT happen here, it happens in the repo's
 * SQL predicate (`listForTenantWithAuth`), because `rows` here is already a single page limited by
 * the database. Filtering in memory after the database has already applied LIMIT would silently
 * return fewer than a full page even when more matching rows exist beyond it, and would leave
 * `nextCursor` permanently null once any filter is active.
 */
export function buildActivityView(rows: AuditEvent[], opts: ActivityViewOpts): ActivityView {
  const page = rows.slice(0, opts.limit);
  const last = page[page.length - 1];
  return {
    rows: page.map((e) => ({
      id: e.id,
      createdAt: e.createdAt,
      actorEmail: e.actorEmail,
      action: e.action,
      outcome: e.outcome,
      targetLabel: e.targetLabel ?? null,
      summary: summarize(e),
      // Tenant admins do not see IPs: a member may also belong to another workspace, and the IP
      // says something about their activity outside this one (spec section 8.2).
      sourceIp: opts.scope === "operator" ? (e.sourceIp ?? null) : null,
    })),
    nextCursor:
      page.length >= opts.limit && last ? encodeCursor({ createdAt: last.createdAt, id: last.id }) : null,
  };
}
