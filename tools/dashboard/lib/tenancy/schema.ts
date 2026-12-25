// SPDX-License-Identifier: Apache-2.0
import { sql } from "drizzle-orm";
import { pgTable, uuid, text, timestamp, customType, index, unique, check, integer, boolean, jsonb } from "drizzle-orm/pg-core";
import { ROLES } from "@/lib/auth/roles";
import type { ReleaseIndex } from "@/lib/updates/release-index";
import type { StoredAccountVersion } from "@/lib/updates/account-versions";

// Postgres BYTEA. fromDriver normalises pglite's Uint8Array to a Node Buffer so
// reads are Buffer-typed across both the pg (prod) and pglite (test) drivers.
const bytea = customType<{ data: Buffer; driverData: Buffer | Uint8Array }>({
  dataType() {
    return "bytea";
  },
  fromDriver(value) {
    return Buffer.isBuffer(value) ? value : Buffer.from(value as Uint8Array);
  },
  toDriver(value) {
    return value;
  },
});

export const tenants = pgTable("tenants", {
  id: uuid("id").primaryKey().defaultRandom(),
  name: text("name").notNull(),
  // tenants.status, demo_expires_at and wind_down_notified_at, and connected_accounts.template_managed,
  // left this file in v0.40.0 and were dropped from the database by migration 0003 (v0.41.0), a
  // release later, so a failed update to v0.41.0 can run v0.40.0's code against the migrated
  // database: Drizzle's select() names every declared column, and v0.40.0 declared none of these.
  // See "declares none of the columns the contract migration drops" in schema.test.ts.
  // tenants.slack_webhook_cipher is no longer declared here, and stays in the database until a
  // later release drops it, so that a failed update can still run v1.7.0's code, which reads it.
  // The next generated migration will contain that drop: take it out until then.
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true })
    .notNull()
    .defaultNow()
    .$onUpdate(() => new Date()),
});

export const connectedAccounts = pgTable(
  "connected_accounts",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    accountId: text("account_id").notNull(),
    label: text("label").notNull(),
    roleArn: text("role_arn").notNull(),
    externalIdCipher: bytea("external_id_cipher").notNull(),
    region: text("region").notNull(),
    resourcePrefix: text("resource_prefix").notNull(),
    bucket: text("bucket"),
    enabledAgents: jsonb("enabled_agents").$type<string[]>(),
    stackName: text("stack_name"),
    /**
     * The dashboard stack's ARN when this row's agents are the dashboard stack's own nested
     * stack, so they update with the dashboard and are not edited, disconnected or updated from
     * the account page. NULL for every wizard-connected account.
     */
    managedByStack: text("managed_by_stack"),
    status: text("status").notNull().default("active"),
    /**
     * When the background sweep last PROBED this row, stamped whether the probe succeeded or
     * threw (#183). This is the sweep's work queue: a bounded pass takes the stalest rows, so
     * the stamp is what makes "bounded" and "every account eventually gets swept" compatible.
     *
     * NULL means never swept, which sorts first, so a freshly connected account is probed on
     * the very next pass rather than waiting behind the existing fleet.
     *
     * Deliberately NOT `updatedAt`: that column means "this row's configuration changed" and is
     * shown as such. Stamping it every ten minutes for every account would destroy that signal,
     * which is why markSwept writes raw SQL rather than going through drizzle's `.update()` and
     * its `$onUpdate` hook.
     */
    lastSweptAt: timestamp("last_swept_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true })
      .notNull()
      .defaultNow()
      .$onUpdate(() => new Date()),
  },
  (t) => ({
    tenantIdx: index("connected_accounts_tenant_idx").on(t.tenantId),
    tenantAccountUnique: unique("connected_accounts_tenant_account_uq").on(t.tenantId, t.accountId),
    // Supports listForSweep's claim query, which filters on status and orders by staleness.
    sweepIdx: index("connected_accounts_sweep_idx").on(t.status, t.lastSweptAt),
  }),
);

/**
 * The role values as a SQL list, for the CHECK on memberships.role. Aurora DSQL has no enum types,
 * and `text({ enum })` constrains only TypeScript (serverless Phase 1 probe P7: a role of
 * 'superuser' was accepted), so without this CHECK a row could hold any string. Built from ROLES so
 * RBAC and the database cannot disagree.
 */
const ROLE_VALUES = sql.raw(ROLES.map((r) => `'${r}'`).join(", "));

export const users = pgTable("users", {
  id: uuid("id").primaryKey().defaultRandom(),
  cognitoSub: text("cognito_sub").notNull().unique(),
  email: text("email").notNull().unique(),
  name: text("name"),
  status: text("status").notNull().default("active"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true })
    .notNull()
    .defaultNow()
    .$onUpdate(() => new Date()),
});

export const memberships = pgTable(
  "memberships",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    role: text("role", { enum: ROLES }).notNull(),
    /**
     * Whether this membership is restricted to specific connected accounts (SF-07).
     *
     * EXPLICIT rather than inferred from "has zero grant rows", and that is the whole point:
     * disconnecting an account deletes the grants pointing at it, so an inferred flag would
     * silently widen a member from one account back to the entire fleet, from code (account
     * disconnect) that has no idea it changed anyone's access.
     *
     * false = every account in the tenant, which is what every row meant before migration 0024.
     * true  = precisely the rows in membership_account_scopes, and zero rows means zero accounts.
     *
     * INVARIANT: never true on an admin membership. See lib/auth/viewer-scope.ts and the
     * setMemberScope action. Admins manage memberships, so a scoped admin could widen their
     * own scope, which would make scope a display filter rather than a boundary.
     */
    scoped: boolean("scoped").notNull().default(false),
    weeklyEmail: boolean("weekly_email").notNull().default(true),
    unsubscribeToken: uuid("unsubscribe_token").notNull().defaultRandom(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true })
      .notNull()
      .defaultNow()
      .$onUpdate(() => new Date()),
  },
  (t) => ({
    userIdx: index("memberships_user_idx").on(t.userId),
    tenantIdx: index("memberships_tenant_idx").on(t.tenantId),
    userTenantUnique: unique("memberships_user_tenant_uq").on(t.userId, t.tenantId),
    unsubscribeTokenUnique: unique("memberships_unsubscribe_token_uq").on(t.unsubscribeToken),
    roleCheck: check("memberships_role_check", sql`${t.role} in (${ROLE_VALUES})`),
  }),
);

/**
 * Which connected accounts a scoped membership may see (SF-07). Only consulted when
 * memberships.scoped is true.
 *
 * connected_account_id references connected_accounts.id (the uuid PK), NOT the 12-digit
 * account_id text, and that is deliberate: it makes a dangling grant unrepresentable and it
 * interacts correctly with both disconnect paths without any repair code.
 *   - remove()           hard-deletes the connected_accounts row, so grants cascade away.
 *   - finishDisconnect() only flips status to 'disabled' and keeps the row, so the grant
 *     survives, pointing at an account the listing methods already filter out by status.
 *
 * Deliberately UNLIKE agent_schedules, which is keyed by (tenant_id, account_id) text with no
 * foreign key and therefore has to be deleted by hand inside remove(). Do not copy that here.
 */
export const membershipAccountScopes = pgTable(
  "membership_account_scopes",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    membershipId: uuid("membership_id")
      .notNull()
      .references(() => memberships.id, { onDelete: "cascade" }),
    connectedAccountId: uuid("connected_account_id")
      .notNull()
      .references(() => connectedAccounts.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    membershipIdx: index("membership_account_scopes_membership_idx").on(t.membershipId),
    grantUnique: unique("membership_account_scopes_membership_account_uq").on(
      t.membershipId,
      t.connectedAccountId,
    ),
  }),
);

/**
 * The named Slack channels a brief is posted to. 'every' covers every connected account, and
 * 'selected' only those ticked in slack_destination_accounts.
 *
 * No updatedAt column with $onUpdate: delivery writes to this row, and only an admin edit may count
 * as a change, which `revision` records.
 */
export const slackDestinations = pgTable(
  "slack_destinations",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    webhookCipher: bytea("webhook_cipher").notNull(),
    coverage: text("coverage", { enum: ["every", "selected"] }).notNull(),
    /** Raised by every admin edit, never by delivery, so an edit of a stale copy can be refused. */
    revision: integer("revision").notNull(),
    lastPostedAt: timestamp("last_posted_at", { withTimezone: true }),
    /** When the current URL last worked, by a brief or a test message. A new URL clears it. */
    testedAt: timestamp("tested_at", { withTimezone: true }),
    failingSince: timestamp("failing_since", { withTimezone: true }),
    /** A code from a fixed list, never Slack's raw answer. */
    lastError: text("last_error"),
    retryAt: timestamp("retry_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    tenantIdx: index("slack_destinations_tenant_idx").on(t.tenantId),
    coverageCheck: check(
      "slack_destinations_coverage_check",
      sql`${t.coverage} in ('every', 'selected')`,
    ),
  }),
);

/**
 * Which connected accounts a 'selected' Slack channel covers. Like membershipAccountScopes, it
 * references connected_accounts.id, so removing an account removes its ticks.
 */
export const slackDestinationAccounts = pgTable(
  "slack_destination_accounts",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    destinationId: uuid("destination_id")
      .notNull()
      .references(() => slackDestinations.id, { onDelete: "cascade" }),
    connectedAccountId: uuid("connected_account_id")
      .notNull()
      .references(() => connectedAccounts.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    accountIdx: index("slack_destination_accounts_account_idx").on(t.connectedAccountId),
    tickUnique: unique("slack_destination_accounts_destination_account_uq").on(
      t.destinationId,
      t.connectedAccountId,
    ),
  }),
);

// Per-IP sign-in throttle (the per-attacker control behind the WAF). One row per sign-in
// attempt; the limiter counts rows in a recent window. DB-backed so it holds across web
// function instances, and because the forwarded Server Action self-fetch means the executing
// action cannot see the attacker IP (the proxy records it on the first request instead).
export const authAttempts = pgTable(
  "auth_attempts",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    ip: text("ip").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    ipIdx: index("auth_attempts_ip_idx").on(t.ip),
  }),
);

// Desired schedule state per connected account + agent rule. Source of truth for cadence/paused
// (sub-project C) so a stack-update (which resets EventBridge rules to the template default) does not
// clobber a customer's customization. A row exists ONLY once the customer has touched the controls;
// the sweep reconciles desired -> live and skips accounts with no rows. Keyed by (tenant, account, rule)
// to match how everything else is addressed.
export const agentSchedules = pgTable(
  "agent_schedules",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    accountId: text("account_id").notNull(),
    agentId: text("agent_id").notNull(),
    ruleName: text("rule_name").notNull(),
    scheduleExpression: text("schedule_expression").notNull(),
    enabled: boolean("enabled").notNull().default(true),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true })
      .notNull()
      .defaultNow()
      .$onUpdate(() => new Date()),
  },
  (t) => ({
    accountIdx: index("agent_schedules_account_idx").on(t.tenantId, t.accountId),
    ruleUnique: unique("agent_schedules_rule_uq").on(t.tenantId, t.accountId, t.ruleName),
  }),
);

// One row per (tenant, account, week-Monday, channel) once the weekly report has been delivered.
// The idempotency ledger for report delivery; the sweep checks it before sending.
export const reportDeliveries = pgTable(
  "report_deliveries",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    tenantId: uuid("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    accountId: text("account_id").notNull(),
    snapshotDate: text("snapshot_date").notNull(),
    channel: text("channel").notNull(),
    recipientCount: integer("recipient_count").notNull().default(0),
    deliveredAt: timestamp("delivered_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    deliveryUnique: unique("report_deliveries_tenant_account_date_channel_uq").on(
      t.tenantId,
      t.accountId,
      t.snapshotDate,
      t.channel,
    ),
  }),
);

/**
 * Append-only record of what people do inside a workspace. See
 * the user activity audit spec.
 *
 * tenant_id is NULLABLE: auth events are written before a tenant is
 * resolved, and a user can belong to several workspaces, so there is no honest tenant to stamp on
 * a login row. Those rows are reached from a tenant view by joining memberships on actor_user_id.
 *
 * actor_email / actor_role / target_label are DENORMALIZED copies frozen at write time. The row
 * they describe is often deleted by the very action being recorded (removeMember deletes the
 * membership), so a record that only held foreign keys would point at nothing an hour later.
 */
export const auditEvents = pgTable(
  "audit_events",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    // RESTRICT, not cascade (serverless Phase 1, probe P4). A cascaded delete is not checked
    // against the privileges of the role that deleted the tenant, so a cascade would let the app
    // role remove audit rows it holds no DELETE on. A tenant therefore cannot be deleted until the
    // purge role has removed its audit rows.
    tenantId: uuid("tenant_id").references(() => tenants.id, { onDelete: "restrict" }),
    actorUserId: uuid("actor_user_id").references(() => users.id, { onDelete: "set null" }),
    actorEmail: text("actor_email").notNull(),
    actorRole: text("actor_role"),
    action: text("action").notNull(),
    outcome: text("outcome").notNull(),
    targetType: text("target_type"),
    targetId: text("target_id"),
    targetLabel: text("target_label"),
    detail: jsonb("detail").notNull().default({}),
    sourceIp: text("source_ip"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    tenantIdx: index("audit_events_tenant_idx").on(t.tenantId, t.createdAt),
    createdIdx: index("audit_events_created_idx").on(t.createdAt),
    actorIdx: index("audit_events_actor_idx").on(t.actorUserId, t.createdAt),
  }),
);

/**
 * Overlap guard for the background jobs pass (serverless roadmap Phase 0). One row per job name
 * while a pass holds it. Replaces a Postgres advisory lock, which Aurora DSQL does not support.
 * See lib/tenancy/job-lock.ts.
 */
export const jobLeases = pgTable("job_leases", {
  name: text("name").primaryKey(),
  holder: uuid("holder").notNull(),
  acquiredAt: timestamp("acquired_at", { withTimezone: true }).notNull(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
});

/**
 * The licenses an install held, from the versions that needed one (until v1.8.0). Nothing reads or
 * writes it from v2.0.0. It stays so that an install rolled back to v1.8.0 finds its license, and
 * because a table is never dropped in the release that stops using it.
 */
export const installedLicenses = pgTable(
  "installed_licenses",
  {
    id: text("id").primaryKey(),
    text: text("text").notNull(),
    source: text("source", { enum: ["settings", "stack", "checkin"] }).notNull(),
    installedBy: uuid("installed_by"),
    installedAt: timestamp("installed_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    sourceCheck: check(
      "installed_licenses_source_check",
      sql`${t.source} in ('settings', 'stack', 'checkin')`,
    ),
  }),
);

/**
 * What the install knows of the vendor's release information (customer-edition check-in and
 * updates spec 4.4): the last regional release index it read, the last failure, and the connected accounts' deployed versions as last read. One row per
 * install, so no tenant column: the id is pinned to 'install' by the check, and every writer
 * upserts that row touching only its own columns (see lib/updates/release-check-repo.ts), so the
 * index read and the version read never overwrite one another. Every column but id
 * and updated_at is nullable because each writer fills its own on its own schedule.
 */
export const releaseCheck = pgTable(
  "release_check",
  {
    id: text("id").primaryKey(),
    /** The parsed index, as lib/updates/release-index.ts returns it (it has no `schema` field). */
    indexJson: jsonb("index_json").$type<ReleaseIndex>(),
    indexCheckedAt: timestamp("index_checked_at", { withTimezone: true }),
    /** Written until v1.8.0, by the license check-in. Nothing reads or writes it now. */
    checkinAt: timestamp("checkin_at", { withTimezone: true }),
    lastError: text("last_error"),
    accountsJson: jsonb("accounts_json").$type<StoredAccountVersion[]>(),
    /** The dashboard version ("vX.Y.Z") that wrote accounts_json (spec 4.4). */
    accountsReadBy: text("accounts_read_by"),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => ({
    idCheck: check("release_check_id_check", sql`${t.id} = 'install'`),
  }),
);
