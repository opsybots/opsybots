// SPDX-License-Identifier: Apache-2.0
/**
 * The Aurora DSQL integration suite (serverless Phase 1, spec section 5.4).
 *
 * Runs ONLY as `pnpm test:dsql` (vitest.dsql.config.ts), against an Aurora DSQL cluster you provide,
 * named by DSQL_TEST_ENDPOINT, as an IAM identity that may connect to it as admin. `pnpm test` never collects it: vitest.config.ts
 * includes *.test.ts files only. It proves on real DSQL what PGlite cannot show: the grant block
 * and its IAM role mapping, privileges as the audit append-only guard, referential actions,
 * optimistic concurrency conflicts, and the adapter's migrator.
 *
 * ISOLATION. Everything lives in schema `ci`, never `public`, and the migrator tracks itself in
 * `ci_drizzle` rather than the shared `drizzle` schema. The baseline is applied after a mechanical
 * "public" to "ci" rename, with search_path=ci on every connection, so its unqualified CREATE TABLE
 * and CREATE INDEX statements land in `ci` too. Two runs must not share one
 * cluster at once.
 *
 * RESET, NOT DROP SCHEMA. DROP SCHEMA is not in DSQL's documented SQL, so `ci` is created once and
 * kept. Each run drops every table in it and the migrator's tracking table, then removes the three
 * things a dropped schema would have taken with it: both roles' USAGE on `ci`, the app role's
 * default privileges in `ci`, and both roles' IAM mappings. Without that, a change that stopped
 * issuing any one of them would still pass here on what an earlier run left behind.
 *
 * SCHEMA USAGE. Production uses `public`, which DSQL's roles use without a grant (probe P2), and on
 * which DSQL rejects GRANT USAGE. A schema the admin creates is not like that, so grantStatements
 * issues GRANT USAGE ON SCHEMA ci TO ci_app, ci_purge first for any schema other than public, and this
 * suite adds no grant of its own: if that statement went missing, both role connections would fail.
 * That holds on every run and not only the first, because the reset above revokes that USAGE before
 * applyGrants re-issues it. Keep the two together: dropping the revoke would let this suite pass on
 * the USAGE an earlier run left behind, which is the regression ruling R14 exists to prevent.
 *
 * FOREIGN KEYS. The baseline added 17 foreign keys NOT VALID, migration 0003 dropped the eight that
 * started in the tables it dropped, migration 0006 added three, and nothing here validates the 12
 * there are now, so the referential tests below run on unvalidated constraints. PostgreSQL enforces a NOT VALID constraint on every new write, so the tests must pass on it.
 */
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { drizzle, migrate } from "@aws/aurora-dsql-drizzle";
import { eq } from "drizzle-orm";
import * as schema from "./schema";
import { applyGrants, type GrantRoles } from "./app-role";
import { retrySchemaChange, withTx, type TenancyDb } from "./db";
import { removeAccount, restoreAccount } from "./account-removal";
import { leaseLock } from "./job-lock";
import { makeMembershipsRepo } from "./memberships-repo";
import { retryConflicts } from "./migrate-runner";
import { renameSchema, splitStatements, STATEMENT_BREAKPOINT } from "./migrations-compat";
import { makeSlackChannelsRepo } from "./slack-channels-repo";
import type { SecretCrypto } from "./crypto";
import { roleArnFromCallerArn } from "./test/role-arn";
import { ensureInstall } from "../install/bootstrap";
import { INSTALL_TENANT_ID } from "../install/constants";
import type { CognitoAdmin } from "../people/cognito-admin";
import { makeAuditRepo } from "../audit/audit-repo";
import { makeReleaseCheckRepo } from "../updates/release-check-repo";
import type { StoredAccountVersion } from "../updates/account-versions";
import { AUDIT_ACTIONS } from "../audit/actions";

// Reversible stand-in for KMS. Not the one in ./test/db, which loads PGlite.
const stubCrypto: SecretCrypto = {
  encrypt: async (s) => Buffer.from(s, "utf8"),
  decrypt: async (b) => Buffer.from(b).toString("utf8"),
};

const SCHEMA = "ci";
const MIGRATIONS_SCHEMA = "ci_drizzle";
const MIGRATIONS_TABLE = "__drizzle_migrations";
const APP_ROLE = "ci_app";
const PURGE_ROLE = "ci_purge";
const DRIZZLE_DIR = fileURLToPath(new URL("../../drizzle", import.meta.url));

/**
 * The tables the application keeps, children before parents: every foreign key points at tenants,
 * users, memberships, connected_accounts or slack_destinations, so each of those sits after the
 * tables that reference it. dropTestTables drops these last. A table the cluster holds that is not
 * named here goes first.
 */
const RESET_DROP_ORDER: readonly string[] = [
  "membership_account_scopes",
  "audit_events",
  "memberships",
  "report_deliveries",
  "agent_schedules",
  "slack_destination_accounts",
  "slack_destinations",
  "connected_accounts",
  "installed_licenses",
  "job_leases",
  "auth_attempts",
  "release_check",
  "users",
  "tenants",
];

type Conn = ReturnType<typeof connect>;

function endpoint(): string {
  const host = process.env.DSQL_TEST_ENDPOINT;
  if (!host) {
    throw new Error(
      "DSQL_TEST_ENDPOINT is not set. This suite needs an Aurora DSQL cluster to run against; set " +
        "DSQL_TEST_ENDPOINT to its endpoint.",
    );
  }
  return host;
}

/**
 * A one-connection pool as `user`, with search_path pinned to the test schema.
 *
 * It retries a schema change (OC001) as the application's own pools do: DSQL refuses a statement on a
 * connection whose copy of the schema is out of date, and this suite changes tables and privileges
 * while its connections are open. Only OC001, so a test that provokes a lost race still sees it.
 */
function connect(user: string) {
  const max = 1;
  const db = drizzle({
    connection: { host: endpoint(), user, max, options: `-c search_path=${SCHEMA}` },
    schema,
  });
  retrySchemaChange(db.$client, max);
  return db;
}

/**
 * Run one statement that changes the schema or a privilege, as the install does: again when DSQL
 * refuses it over a conflict. DSQL analyzes a table in the background after a write, and that job
 * can be updating the catalog rows of the very table a DROP or a GRANT names (OC000).
 */
async function ddl(conn: Conn, text: string): Promise<void> {
  await retryConflicts(conn.$client).query(text);
}

/** SQLSTATE of a pg error, or of the pg error a Drizzle error wraps as its cause. */
function sqlState(err: unknown): string | undefined {
  let e: unknown = err;
  while (e !== null && typeof e === "object") {
    const code = (e as { code?: unknown }).code;
    if (typeof code === "string" && /^[0-9A-Z]{5}$/.test(code)) return code;
    e = (e as { cause?: unknown }).cause;
  }
  return undefined;
}

async function expectRejected(work: Promise<unknown>, codes: string[], why: string): Promise<void> {
  const outcome = await work.then(
    () => ({ ok: true as const }),
    (err: unknown) => ({ ok: false as const, err }),
  );
  if (outcome.ok) {
    throw new Error(`${why}: expected SQLSTATE ${codes.join(" or ")}, but the statement succeeded`);
  }
  expect(codes, `${why}: ${String(outcome.err)}`).toContain(sqlState(outcome.err));
}

async function one(
  conn: Conn,
  text: string,
  params: unknown[] = [],
): Promise<Record<string, unknown>> {
  const { rows } = await conn.$client.query(text, params);
  const row = rows[0] as Record<string, unknown> | undefined;
  if (!row) throw new Error(`expected a row from: ${text}`);
  return row;
}

/** Every table in `ci`, children before parents, then the migrator's tracking table. */
async function dropTestTables(admin: Conn): Promise<void> {
  const { rows } = await admin.$client.query(
    "select table_name from information_schema.tables " +
      "where table_schema = $1 and table_type = 'BASE TABLE'",
    [SCHEMA],
  );
  const present = new Set(rows.map((r) => String(r.table_name)));
  const known = RESET_DROP_ORDER;
  // Unknown tables first: a table an earlier run's test left behind has no foreign key, the six
  // tables the contract migration drops are children of tenants and users with no foreign key
  // between them (a standing cluster's schema still holds them until that migration has run on
  // it), and a table a future migration adds without joining RESET_DROP_ORDER is likelier a
  // child than a parent.
  const unknown = [...present].filter((t) => !known.includes(t)).sort();
  for (const table of [...unknown, ...known.filter((t) => present.has(t))]) {
    await ddl(admin, `DROP TABLE ${SCHEMA}."${table}"`);
  }
  const tracking = await admin.$client.query(
    "select 1 from information_schema.tables where table_schema = $1 and table_name = $2",
    [MIGRATIONS_SCHEMA, MIGRATIONS_TABLE],
  );
  if (tracking.rows.length > 0) {
    await ddl(admin, `DROP TABLE ${MIGRATIONS_SCHEMA}.${MIGRATIONS_TABLE}`);
  }
}

/** Undo what the previous run's grant block left on the two roles, so this run proves it again. */
async function revokePreviousGrants(admin: Conn): Promise<void> {
  const { rows: mappings } = await admin.$client.query(
    "select pg_role_name, arn from sys.iam_pg_role_mappings where pg_role_name in ($1, $2)",
    [APP_ROLE, PURGE_ROLE],
  );
  for (const m of mappings) {
    await ddl(admin, `AWS IAM REVOKE ${String(m.pg_role_name)} FROM '${String(m.arn)}'`);
  }
  const { rows: roles } = await admin.$client.query(
    "select rolname from pg_roles where rolname in ($1, $2)",
    [APP_ROLE, PURGE_ROLE],
  );
  const present = new Set(roles.map((r) => String(r.rolname)));
  // USAGE on `ci` is the grant that a dropped schema would have taken with it and that survives
  // here instead, because ruling R11 keeps `ci` forever. Revoking it is what makes the header's
  // claim true on the standing cluster and not only on a brand-new one: applyGrants has to issue
  // GRANT USAGE again on every run, so deleting that statement from grantStatements fails this
  // suite rather than passing on an earlier run's leftovers. The table-level grants need no revoke,
  // because dropTestTables has already dropped every table they name.
  for (const role of [APP_ROLE, PURGE_ROLE]) {
    if (present.has(role)) {
      await ddl(admin, `REVOKE USAGE ON SCHEMA ${SCHEMA} FROM ${role}`);
    }
  }
  if (present.has(APP_ROLE)) {
    await ddl(
      admin,
      `ALTER DEFAULT PRIVILEGES IN SCHEMA ${SCHEMA} ` +
        `REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM ${APP_ROLE}`,
    );
  }
}

interface JournalEntry {
  when: number;
  tag: string;
}

/** The committed migrations with "public" renamed to "ci", where the adapter's migrator reads them. */
function writeRenamedMigrations(): { folder: string; journal: JournalEntry[] } {
  const folder = mkdtempSync(path.join(tmpdir(), "dsql-ci-migrations-"));
  mkdirSync(path.join(folder, "meta"));
  const journalText = readFileSync(path.join(DRIZZLE_DIR, "meta", "_journal.json"), "utf8");
  writeFileSync(path.join(folder, "meta", "_journal.json"), journalText);
  const journal = (JSON.parse(journalText) as { entries: JournalEntry[] }).entries;
  for (const { tag } of journal) {
    const original = readFileSync(path.join(DRIZZLE_DIR, `${tag}.sql`), "utf8");
    const renamed = splitStatements(original)
      .map((s) => renameSchema(s, "public", SCHEMA))
      .join(`\n${STATEMENT_BREAKPOINT}\n`);
    if (renamed.includes('"public".')) {
      throw new Error(`${tag}.sql still names "public" after the rename to "${SCHEMA}"`);
    }
    writeFileSync(path.join(folder, `${tag}.sql`), renamed);
  }
  return { folder, journal };
}

const CREATE_INDEX_ASYNC = /^CREATE\s+(?:UNIQUE\s+)?INDEX\s+ASYNC\s+"([^"]+)"/i;
const CREATE_TABLE = /^CREATE\s+TABLE\s+"([^"]+)"/i;

/** A statement that creates one index or one table, and where the migrator tracks it. */
interface CreateStatement {
  /** The journal entry's `when`, which the migrator stores as migration_folder_millis. */
  millis: number;
  /** The statement's position in its file, which the migrator stores as statement_index. */
  index: number;
  text: string;
  kind: "INDEX" | "TABLE";
  name: string;
}

/**
 * The last CREATE TABLE or CREATE [UNIQUE] INDEX ASYNC across the whole journal, in the order the
 * migrator applies them, or undefined when the journal creates neither. It is not the last
 * statement of the last entry, because a migration that only drops ends with a DROP, which leaves
 * nothing to remove and rebuild. Each file is split exactly as drizzle's readMigrationFiles splits
 * it, empty chunks included, so `index` is the migrator's own.
 */
function lastCreateStatement(migrations: {
  folder: string;
  journal: JournalEntry[];
}): CreateStatement | undefined {
  let last: CreateStatement | undefined;
  for (const { tag, when } of migrations.journal) {
    const chunks = readFileSync(path.join(migrations.folder, `${tag}.sql`), "utf8").split(
      STATEMENT_BREAKPOINT,
    );
    for (const [index, chunk] of chunks.entries()) {
      const text = chunk.trim();
      const asIndex = CREATE_INDEX_ASYNC.exec(text);
      const asTable = CREATE_TABLE.exec(text);
      if (asIndex) last = { millis: when, index, text, kind: "INDEX", name: asIndex[1]! };
      else if (asTable) last = { millis: when, index, text, kind: "TABLE", name: asTable[1]! };
    }
  }
  return last;
}

describe("Aurora DSQL integration", () => {
  let admin: Conn;
  let app: Conn;
  let appOther: Conn;
  let purge: Conn;
  let roleArn: string;
  let roles: GrantRoles;
  let migrations: { folder: string; journal: JournalEntry[] } | undefined;
  const migrateConfig = () => ({
    migrationsFolder: migrations!.folder,
    migrationsSchema: MIGRATIONS_SCHEMA,
    migrationsTable: MIGRATIONS_TABLE,
  });

  beforeAll(async () => {
    endpoint();
    const caller = await new STSClient({}).send(new GetCallerIdentityCommand({}));
    roleArn = roleArnFromCallerArn(caller.Arn ?? "");

    // On a brand-new cluster the schema does not exist when the connection opens, and
    // current_schema() resolves only schemas that do, so create it on a throwaway session:
    // a fresh one then proves the -c search_path option took, with no cache dependency.
    const bootstrap = connect("admin");
    await bootstrap.$client.query(`CREATE SCHEMA IF NOT EXISTS ${SCHEMA}`);
    await bootstrap.$client.end();
    admin = connect("admin");
    expect((await one(admin, "select current_schema() as s")).s).toBe(SCHEMA);
    await dropTestTables(admin);
    await revokePreviousGrants(admin);

    migrations = writeRenamedMigrations();
    const started = Date.now();
    const result = await migrate(admin, migrateConfig());
    // Spec 5.4 asks for this number: it decides whether the job must skip an unchanged rebuild.
    console.log(`[dsql-integration] baseline applied in ${Date.now() - started} ms`, result);
    if (!result.success) {
      throw new Error(`baseline did not apply: ${JSON.stringify(result.error)}`);
    }

    roles = {
      app: APP_ROLE,
      purge: PURGE_ROLE,
      appIamRoleArn: roleArn,
      schema: SCHEMA,
    };
    await applyGrants(retryConflicts(admin.$client), roles);
    // db:migrate re-applies the block on every deploy, so a second pass must succeed too.
    await applyGrants(retryConflicts(admin.$client), roles);

    app = connect(APP_ROLE);
    appOther = connect(APP_ROLE);
    purge = connect(PURGE_ROLE);
    for (const [conn, role] of [
      [app, APP_ROLE],
      [appOther, APP_ROLE],
      [purge, PURGE_ROLE],
    ] as const) {
      expect(await one(conn, "select current_user as u, current_schema() as s")).toEqual({
        u: role,
        s: SCHEMA,
      });
    }
  });

  afterAll(async () => {
    await Promise.all([admin, app, appOther, purge].map((c) => c?.$client.end()));
    if (migrations) rmSync(migrations.folder, { recursive: true, force: true });
  });

  const newTenant = async (): Promise<string> =>
    String((await one(app, "insert into tenants (name) values ($1) returning id", ["ci"])).id);

  const newUser = async (): Promise<string> => {
    const tag = randomUUID();
    const row = await one(
      app,
      "insert into users (cognito_sub, email) values ($1, $2) returning id",
      [tag, `${tag}@example.com`],
    );
    return String(row.id);
  };

  const newAuditRow = async (tenantId: string | null, actorUserId: string | null = null) => {
    const row = await one(
      app,
      "insert into audit_events (tenant_id, actor_user_id, actor_email, action, outcome) " +
        "values ($1, $2, 'ci@example.com', 'ci.test', 'success') returning id",
      [tenantId, actorUserId],
    );
    return String(row.id);
  };

  // FIRST, before any block that creates a tenant: ensureInstall refuses to run while a tenant
  // other than the install tenant exists, and the blocks below each create their own. beforeAll has
  // just rebuilt every table, so the schema holds no tenant yet. This is the case PGlite cannot show
  // (customer edition spec, section 6): two runs racing on the install tenant's fixed primary key
  // and on the admin's users and membership rows, settled by DSQL's conflict at commit and
  // withTx's retry.
  describe("the install bootstrap", () => {
    /** Stands in for Cognito: the first createLogin creates the login, every later one finds it. */
    function fakeCognito(): CognitoAdmin {
      const sub = randomUUID();
      let exists = false;
      return {
        async createLogin() {
          const created = !exists;
          exists = true;
          return { sub, created };
        },
        async resendLogin() {},
        async endSignIns() {},
        async replacePassword() {},
        async deleteLogin() {
          return { deleted: true };
        },
        async pendingEmails() {
          return new Set<string>();
        },
      };
    }

    it("makes one install tenant and one admin from two concurrent runs, and a third run changes nothing", async () => {
      const cognito = fakeCognito();
      const input = { organizationName: "CI install", adminEmail: `${randomUUID()}@example.com` };
      // Two pools, so the runs are concurrent on the cluster: each connection holds one transaction.
      const runs = await Promise.all([
        ensureInstall({ db: app, cognito }, input),
        ensureInstall({ db: appOther, cognito }, input),
      ]);
      expect(runs.filter((r) => r.tenantCreated)).toHaveLength(1);
      expect(runs.filter((r) => r.admin.membershipCreated)).toHaveLength(1);

      const tenantRows = await app.$client.query("select id, name from tenants");
      expect(tenantRows.rows).toEqual([{ id: INSTALL_TENANT_ID, name: "CI install" }]);
      const membershipRows = await app.$client.query(
        "select role, scoped from memberships where tenant_id = $1",
        [INSTALL_TENANT_ID],
      );
      expect(membershipRows.rows).toEqual([{ role: "admin", scoped: false }]);
      const auditRows = async () =>
        (await app.$client.query("select action from audit_events where tenant_id = $1", [INSTALL_TENANT_ID]))
          .rows;
      // One member.added: the run whose membership insert lost the race retried, found the
      // membership, and recorded nothing.
      expect(await auditRows()).toEqual([{ action: "member.added" }]);

      const third = await ensureInstall({ db: app, cognito }, input);
      expect(third).toMatchObject({
        tenantCreated: false,
        admin: { loginCreated: false, membershipCreated: false, previousRole: "admin" },
      });
      expect(await auditRows()).toEqual([{ action: "member.added" }]);
    });
  });

  describe("the grant block", () => {
    it("maps both database roles to the caller's IAM role", async () => {
      const { rows } = await admin.$client.query(
        "select pg_role_name, arn from sys.iam_pg_role_mappings " +
          "where pg_role_name in ($1, $2) order by pg_role_name",
        [APP_ROLE, PURGE_ROLE],
      );
      expect(rows.map((r) => ({ role: r.pg_role_name, arn: r.arn }))).toEqual([
        { role: APP_ROLE, arn: roleArn },
        { role: PURGE_ROLE, arn: roleArn },
      ]);
    });

    it("gives the app role all four DML verbs on an ordinary table", async () => {
      const id = String(
        (await one(app, "insert into auth_attempts (ip) values ('192.0.2.1') returning id")).id,
      );
      await app.$client.query("update auth_attempts set ip = '192.0.2.2' where id = $1", [id]);
      const read = await one(app, "select ip from auth_attempts where id = $1", [id]);
      expect(read.ip).toBe("192.0.2.2");
      const { rowCount } = await app.$client.query("delete from auth_attempts where id = $1", [id]);
      expect(rowCount).toBe(1);
    });

    // Every update re-applies the grants while the dashboard's connections are open. Without
    // retrySchemaChange, DSQL refused the next statement after 10 of 12 such changes.
    it("keeps an open connection working when the grants are applied again under it", async () => {
      for (let round = 0; round < 6; round++) {
        await newTenant();
        await applyGrants(retryConflicts(admin.$client), roles);
        await newTenant();
      }
    });

    it("covers a table created after the grants, through the default privileges", async () => {
      const table = `${SCHEMA}.ci_created_after_grants`;
      await ddl(admin, `CREATE TABLE ${table} (id uuid PRIMARY KEY, note text NOT NULL)`);
      try {
        const id = randomUUID();
        await app.$client.query(`insert into ${table} (id, note) values ($1, 'a')`, [id]);
        await app.$client.query(`update ${table} set note = 'b' where id = $1`, [id]);
        const { rowCount } = await app.$client.query(`delete from ${table} where id = $1`, [id]);
        expect(rowCount).toBe(1);
      } finally {
        await ddl(admin, `DROP TABLE ${table}`);
      }
    });

    it("gives the app role no CREATE TABLE, in public or in the application schema", async () => {
      // Spec 5.1: if the app role could create tables in public, the tables must move to a
      // dedicated schema before the cutover. 42501 is PostgreSQL's permission denial; 0A000 is how
      // DSQL refused other statements on public in probe P2. Either means no table. The admin ran
      // the identical CREATE TABLE in the test above, so neither code can come from its shape.
      for (const target of ["public", SCHEMA]) {
        const table = `${target}.ci_app_create_probe`;
        try {
          await expectRejected(
            app.$client.query(`CREATE TABLE ${table} (id uuid PRIMARY KEY, note text NOT NULL)`),
            ["42501", "0A000"],
            `CREATE TABLE in ${target} as ${APP_ROLE}`,
          );
        } finally {
          await ddl(admin, `DROP TABLE IF EXISTS ${table}`);
        }
      }
    });
  });

  describe("the audit table is append-only", () => {
    it("denies the app role UPDATE and DELETE on audit_events", async () => {
      const id = await newAuditRow(await newTenant());
      await expectRejected(
        app.$client.query("update audit_events set outcome = 'tampered' where id = $1", [id]),
        ["42501"],
        "app UPDATE audit_events",
      );
      await expectRejected(
        app.$client.query("delete from audit_events where id = $1", [id]),
        ["42501"],
        "app DELETE audit_events",
      );
    });

    it("lets the purge role delete audit rows in the prune's statement shape, and nothing else", async () => {
      const tenantId = await newTenant();
      const auditId = await newAuditRow(tenantId);
      const { rows } = await purge.$client.query(
        "delete from audit_events where id in " +
          "(select id from audit_events where tenant_id = $1 order by created_at limit 1000) " +
          "returning id",
        [tenantId],
      );
      expect(rows.map((r) => r.id)).toEqual([auditId]);

      const denied: Array<[string, string, unknown[]]> = [
        ["purge SELECT tenants", "select count(*) from tenants", []],
        ["purge INSERT tenants", "insert into tenants (name) values ('ci')", []],
        ["purge DELETE tenants", "delete from tenants where id = $1", [tenantId]],
        [
          "purge INSERT audit_events",
          "insert into audit_events (actor_email, action, outcome) " +
            "values ('ci@example.com', 'ci.test', 'success')",
          [],
        ],
        [
          "purge UPDATE audit_events",
          "update audit_events set outcome = 'tampered' where tenant_id = $1",
          [tenantId],
        ],
      ];
      for (const [why, text, params] of denied) {
        await expectRejected(purge.$client.query(text, params), ["42501"], why);
      }
    });

    it("blocks deleting a tenant that has audit rows, until the purge role removes them", async () => {
      const tenantId = await newTenant();
      await newAuditRow(tenantId);
      await expectRejected(
        app.$client.query("delete from tenants where id = $1", [tenantId]),
        ["23503"],
        "app DELETE tenant with audit rows (ON DELETE RESTRICT)",
      );
      await purge.$client.query("delete from audit_events where tenant_id = $1", [tenantId]);
      const { rowCount } = await app.$client.query("delete from tenants where id = $1", [tenantId]);
      expect(rowCount).toBe(1);
    });

    it("still nulls actor_user_id when the actor is deleted, without UPDATE on the table", async () => {
      const userId = await newUser();
      const auditId = await newAuditRow(null, userId);
      await app.$client.query("delete from users where id = $1", [userId]);
      const row = await one(app, "select actor_user_id from audit_events where id = $1", [auditId]);
      expect(row.actor_user_id).toBeNull();
    });
  });

  describe("schema rules the baseline carries", () => {
    it("rejects an unknown role on memberships", async () => {
      const tenantId = await newTenant();
      const userId = await newUser();
      await expectRejected(
        app.$client.query(
          "insert into memberships (user_id, tenant_id, role) values ($1, $2, 'superuser')",
          [userId, tenantId],
        ),
        ["23514"],
        "memberships role CHECK",
      );
    });

    it("round-trips the jsonb array through the schema's column type", async () => {
      const tenantId = await newTenant();
      const agents = ["cost-watchdog", "iam-auditor"];
      const [account] = await app
        .insert(schema.connectedAccounts)
        .values({
          tenantId,
          accountId: "123456789012",
          label: "ci",
          roleArn: "arn:aws:iam::123456789012:role/ci",
          externalIdCipher: Buffer.from("ci"),
          region: "us-east-1",
          resourcePrefix: "ci",
          enabledAgents: agents,
        })
        .returning({ id: schema.connectedAccounts.id });
      const [readAccount] = await app
        .select({ enabledAgents: schema.connectedAccounts.enabledAgents })
        .from(schema.connectedAccounts)
        .where(eq(schema.connectedAccounts.id, account!.id));
      expect(readAccount?.enabledAgents).toEqual(agents);
    });
  });

  describe("optimistic concurrency", () => {
    it("gives exactly one of two concurrent lease claims the lease, in each of 10 races", async () => {
      // leaseLock reports a 40001 as busy, so the conflict is only visible by watching execute.
      const codes: string[] = [];
      const watching = (db: TenancyDb): TenancyDb =>
        new Proxy(db, {
          get(target, prop, receiver) {
            if (prop !== "execute") return Reflect.get(target, prop, receiver);
            return async (query: Parameters<TenancyDb["execute"]>[0]) => {
              try {
                return await target.execute(query);
              } catch (err) {
                codes.push(sqlState(err) ?? String(err));
                throw err;
              }
            };
          },
        });
      const first = leaseLock(watching(app), 60_000);
      const second = leaseLock(watching(appOther), 60_000);
      for (let race = 0; race < 10; race++) {
        const key = `ci-race-${randomUUID()}`;
        const won = await Promise.all([first.tryLock(key), second.tryLock(key)]);
        expect(won.filter(Boolean), `race ${race}: ${JSON.stringify(won)}`).toHaveLength(1);
      }
      // tryLock rethrows anything but 40001, so each loser either saw the winner's row (no error)
      // or lost at commit with 40001. Probe P5 saw 40001 in all 40 of its races; requiring at least
      // one here proves the conflict path ran on DSQL, not only the sequential one.
      expect(codes.every((c) => c === "40001"), codes.join(", ")).toBe(true);
      expect(codes.length).toBeGreaterThan(0);
    });

    it("retries a withTx callback whose commit loses a conflict, and commits the retry", async () => {
      const tenantId = await newTenant();
      let attempts = 0;
      const result = await withTx(async (tx) => {
        attempts += 1;
        await tx
          .update(schema.tenants)
          .set({ name: `ci-attempt-${attempts}` })
          .where(eq(schema.tenants.id, tenantId));
        if (attempts === 1) {
          // A write to the same row on another connection commits first, so this transaction's
          // COMMIT fails with 40001 and withTx must run the callback again.
          await appOther.$client.query("update tenants set name = 'ci-competitor' where id = $1", [
            tenantId,
          ]);
        }
        return attempts;
      }, app);
      expect(result).toBe(2);
      const row = await one(appOther, "select name from tenants where id = $1", [tenantId]);
      expect(row.name).toBe("ci-attempt-2");
    });
  });

  // check-in and updates spec 4.4: mergeAccount reads the cached account list and writes it back,
  // so two merges for different accounts at once must both survive. Run as two statements, the
  // later write would overwrite the earlier one silently; run in one transaction, DSQL fails the
  // later commit with 40001 and withTx re-runs the callback against the winner's list. The races
  // run on two connections, each round starting from an empty list (the first from no row at all,
  // so the insert path races on the primary key too).
  describe("the release check's account list", () => {
    const entry = (id: string): StoredAccountVersion => ({
      connectedAccountId: id,
      awsAccountId: "111122223333",
      lowest: "v0.43.0",
      readAt: "2026-10-19T09:00:00Z",
    });

    it("keeps both entries when two merges for different accounts run at once", async () => {
      const at = new Date("2026-10-19T10:00:00Z");
      const first = makeReleaseCheckRepo(app);
      const second = makeReleaseCheckRepo(appOther);
      for (let race = 0; race < 5; race++) {
        if (race > 0) await first.writeAccounts([], "v0.43.0", at);
        await Promise.all([
          first.mergeAccount(entry(`ci-a-${race}`), at),
          second.mergeAccount(entry(`ci-b-${race}`), at),
        ]);
        const row = await first.read();
        expect(
          row?.accounts?.map((a) => a.connectedAccountId).sort(),
          `race ${race}`,
        ).toEqual([`ci-a-${race}`, `ci-b-${race}`]);
      }
    });
  });

  // customer edition A, Task 13F: changeMemberRole (app/(app)/members/actions.ts) writes the role
  // inside its own withTx, so the write must not open a second transaction. Bare PGlite turns a
  // nested one into a SAVEPOINT and passes, which is why makeTestDb() refuses it the way the
  // adapter does; the first test below proves the adapter itself still refuses. writeRole runs
  // the two statements on the caller's own transaction handle, with no transaction of its own.
  describe("a role change stays in one flat transaction", () => {
    it("rejects a nested transaction on the real adapter, so a future change that allows nesting is noticed", async () => {
      await expect(withTx(async (tx) => withTx(async () => 1, tx), app)).rejects.toThrow(
        /keeps transactions flat/,
      );
    });

    it("commits writeRole and an audit row together, in one transaction", async () => {
      const tenantId = await newTenant();
      const userId = await newUser();
      const membership = await one(
        app,
        "insert into memberships (user_id, tenant_id, role, scoped) values ($1, $2, 'editor', true) returning id",
        [userId, tenantId],
      );
      const membershipId = String(membership.id);
      const account = await one(
        app,
        "insert into connected_accounts " +
          "(tenant_id, account_id, label, role_arn, external_id_cipher, region, resource_prefix) " +
          "values ($1, '123456789012', 'ci', 'arn:aws:iam::123456789012:role/ci', $2, 'us-east-1', 'ci') " +
          "returning id",
        [tenantId, Buffer.from("ci")],
      );
      await app.$client.query(
        "insert into membership_account_scopes (membership_id, connected_account_id) values ($1, $2)",
        [membershipId, String(account.id)],
      );

      await withTx(async (tx) => {
        await makeMembershipsRepo({ db: tx }).writeRole(membershipId, "admin");
        await makeAuditRepo({ db: tx }).record({
          tenantId,
          actorUserId: userId,
          actorEmail: "ci@example.com",
          actorRole: "admin",
          action: AUDIT_ACTIONS.memberRoleChanged,
          outcome: "success",
          targetType: "membership",
          targetId: membershipId,
          targetLabel: "ci@example.com",
          detail: { from: "editor", to: "admin" },
          sourceIp: null,
        });
      }, app);

      const row = await one(app, "select role, scoped from memberships where id = $1", [
        membershipId,
      ]);
      expect(row.role).toBe("admin");
      expect(row.scoped).toBe(false);
      const grants = await app.$client.query(
        "select count(*)::int as n from membership_account_scopes where membership_id = $1",
        [membershipId],
      );
      expect(grants.rows[0].n).toBe(0);
      const audits = await app.$client.query(
        "select count(*)::int as n from audit_events where target_id = $1 and action = $2",
        [membershipId, AUDIT_ACTIONS.memberRoleChanged],
      );
      expect(audits.rows[0].n).toBe(1);
    });
  });

  describe("Slack channels", () => {
    it("deleting a connected account removes its ticks and keeps the channel", async () => {
      const tenantId = await newTenant();
      const account = await one(
        app,
        "insert into connected_accounts " +
          "(tenant_id, account_id, label, role_arn, external_id_cipher, region, resource_prefix) " +
          "values ($1, '123456789012', 'ci', 'arn:aws:iam::123456789012:role/ci', $2, 'us-east-1', 'ci') " +
          "returning id",
        [tenantId, Buffer.from("ci")],
      );
      const channel = await one(
        app,
        "insert into slack_destinations (tenant_id, name, webhook_cipher, coverage, revision) " +
          "values ($1, '#ci', $2, 'selected', 1) returning id",
        [tenantId, Buffer.from("ci")],
      );
      await app.$client.query(
        "insert into slack_destination_accounts (destination_id, connected_account_id) values ($1, $2)",
        [String(channel.id), String(account.id)],
      );

      await app.$client.query("delete from connected_accounts where id = $1", [String(account.id)]);

      const ticks = await app.$client.query(
        "select count(*)::int as n from slack_destination_accounts where destination_id = $1",
        [String(channel.id)],
      );
      expect(ticks.rows[0].n).toBe(0);
      const channels = await app.$client.query(
        "select count(*)::int as n from slack_destinations where id = $1",
        [String(channel.id)],
      );
      expect(channels.rows[0].n).toBe(1);
    });

    // The restore reads the channel before it commits, and an edit that commits in between must
    // still be seen. The edit is run from inside the restore's first attempt, after all its
    // statements and before its commit, so the two overlap every time rather than by chance.
    it("keeps a restored account off a channel edited before the restore committed", async () => {
      const tenantId = await newTenant();
      const connectAccount = (accountId: string) =>
        app.$client.query(
          "insert into connected_accounts " +
            "(tenant_id, account_id, label, role_arn, external_id_cipher, region, resource_prefix) " +
            "values ($1, $2, 'ci', 'arn:aws:iam::123456789012:role/ci', $3, 'us-east-1', 'ci')",
          [tenantId, accountId, Buffer.from("ci")],
        );
      await connectAccount("111122223333");
      await connectAccount("444455556666");
      const channels = makeSlackChannelsRepo({ db: app, crypto: stubCrypto });
      const otherChannels = makeSlackChannelsRepo({ db: appOther, crypto: stubCrypto });
      const made = await channels.create(tenantId, {
        name: "#ci",
        coverage: "selected",
        accountIds: ["111122223333"],
        url: "https://hooks.slack.com/services/example/one",
      });
      if (!made.ok) throw new Error(made.reason);
      const backup = await removeAccount(app, tenantId, "111122223333");

      let attempts = 0;
      let edited = false;
      const overlapped = Object.assign(Object.create(app) as typeof app, {
        transactionWithRetry: <T>(fn: (tx: TenancyDb) => Promise<T>) =>
          app.transactionWithRetry(async (tx) => {
            attempts += 1;
            const result = await fn(tx as TenancyDb);
            if (attempts === 1) {
              const edit = await otherChannels.update(tenantId, made.id, 1, {
                name: "#ci",
                coverage: "selected",
                accountIds: ["444455556666"],
                url: "https://hooks.slack.com/services/example/two",
              });
              edited = edit.ok;
            }
            return result;
          }),
      });

      expect(await restoreAccount(overlapped, backup!)).toEqual({ skippedSlackChannels: 1 });
      expect(edited).toBe(true);
      expect(attempts).toBe(2);
      expect((await channels.list(tenantId))[0]!.accountIds).toEqual(["444455556666"]);
      expect(await channels.forPost(tenantId, made.id, "111122223333")).toBeNull();
    });
  });

  // The two statements the contract migration (0003) uses, proved here on real DSQL. AWS's DSQL
  // ALTER TABLE syntax lists DROP [ COLUMN ], and its DDL table lists DROP TABLE with no clauses,
  // so the migration drops each table without CASCADE. The scratch table is created and dropped in
  // `ci` by the admin, one DDL statement per transaction (each query on the admin's one-connection
  // pool is its own transaction), and the dropped column has the shape of the ones the migration
  // drops: NOT NULL with a default. The table holds a row when the column goes, because the
  // migration drops columns from populated tables (`tenants` always holds the install row).
  describe("the statements the contract migration uses", () => {
    it("DROP COLUMN and a plain DROP TABLE run on DSQL", async () => {
      const name = "ci_contract_drop_probe";
      const table = `${SCHEMA}.${name}`;
      const columns = async (): Promise<string[]> => {
        const { rows } = await admin.$client.query(
          "select column_name from information_schema.columns where table_schema = $1 and table_name = $2",
          [SCHEMA, name],
        );
        return rows.map((r) => String(r.column_name)).sort();
      };
      const exists = async (): Promise<boolean> => {
        const { rows } = await admin.$client.query(
          "select 1 from pg_tables where schemaname = $1 and tablename = $2",
          [SCHEMA, name],
        );
        return rows.length > 0;
      };
      try {
        await ddl(
          admin,
          `CREATE TABLE ${table} (id uuid PRIMARY KEY, kept text NOT NULL, dropped text NOT NULL DEFAULT 'active')`,
        );
        expect(await columns()).toEqual(["dropped", "id", "kept"]);
        const id = randomUUID();
        await admin.$client.query(`INSERT INTO ${table} (id, kept) VALUES ($1, 'row')`, [id]);
        expect((await admin.$client.query(`SELECT * FROM ${table}`)).rows).toEqual([
          { id, kept: "row", dropped: "active" },
        ]);

        await ddl(admin, `ALTER TABLE ${table} DROP COLUMN dropped`);
        expect(await columns()).toEqual(["id", "kept"]);
        // The row survived the drop, and it no longer carries the dropped column.
        expect((await admin.$client.query(`SELECT * FROM ${table}`)).rows).toEqual([
          { id, kept: "row" },
        ]);

        await ddl(admin, `DROP TABLE ${table}`);
        expect(await exists()).toBe(false);
      } finally {
        await ddl(admin, `DROP TABLE IF EXISTS ${table}`);
      }
    });
  });

  // Last, because it drops and rebuilds whatever the last CREATE statement in the journal creates.
  describe("the adapter's migrator", () => {
    it("resumes an interrupted run, and a run after that is a no-op", async () => {
      // An index or a table is what can be removed to simulate the kill. Later statements, such as
      // a drop-only migration's, stay tracked: the migrator keeps each statement's row on its own,
      // so the one row deleted below is the only statement the resumed run applies.
      const target = lastCreateStatement(migrations!);
      if (!target) {
        throw new Error(
          "this test interrupts the migrator by removing what the last CREATE statement made, " +
            "an index or a table, but the journal creates neither",
        );
      }
      const exists =
        target.kind === "INDEX"
          ? "select 1 from pg_indexes where schemaname = $1 and indexname = $2"
          : "select 1 from pg_tables where schemaname = $1 and tablename = $2";
      const targetExists = async () => {
        const { rows } = await admin.$client.query(exists, [SCHEMA, target.name]);
        return rows.length > 0;
      };

      // What a run killed before that statement leaves: no index or table, no tracking row.
      await admin.$client.query(
        `delete from ${MIGRATIONS_SCHEMA}.${MIGRATIONS_TABLE} ` +
          "where migration_folder_millis = $1 and statement_index = $2",
        [target.millis, target.index],
      );
      await ddl(admin, `DROP ${target.kind} ${SCHEMA}."${target.name}"`);
      expect(await targetExists()).toBe(false);

      const resumed = await migrate(admin, migrateConfig());
      expect(resumed).toMatchObject({ success: true, appliedStatements: 1 });
      expect(await targetExists()).toBe(true);

      const again = await migrate(admin, migrateConfig());
      expect(again).toMatchObject({ success: true, appliedStatements: 0, totalStatements: 0 });
    });
  });
});
