// SPDX-License-Identifier: Apache-2.0
/**
 * The one definition of what the application's database roles may do (#350, serverless Phase 1).
 *
 * Three roles, spec section 5.1:
 *   admin           owns every table; migrations, the copy, the reset and admin scripts connect as it.
 *   <app>           the web tier and the jobs pass: the four DML verbs, minus UPDATE and DELETE on
 *                   audit_events, and nothing else (no ownership, no DDL).
 *   <purge>         the audit retention prune: SELECT and DELETE on audit_events, and nothing else.
 *
 * `db:migrate` re-applies this block on every deploy, right after the schema changes, so grants can
 * never lag a new table.
 *
 * Two statements from the RDS version are gone because Aurora DSQL rejects them on the public
 * schema with 0A000 "feature not supported on system entity" (spec P2): REVOKE CREATE ON SCHEMA
 * public FROM PUBLIC, and GRANT USAGE ON SCHEMA public. The probe showed a role reads public tables
 * without the USAGE grant. A schema other than public (the CI integration suite's `ci`) is an
 * ordinary schema, where a role without USAGE is denied every table in it, so the block grants USAGE
 * there and only there.
 */
import type { SqlExecutor } from "./migrations-compat";

export interface GrantRoles {
  app: string;
  purge: string;
  /** The IAM role both database roles are mapped to. null on local Postgres, which has no IAM. */
  appIamRoleArn: string | null;
  /** Defaults to "public". */
  schema?: string;
}

/**
 * A Postgres identifier cannot be a bind parameter, so a role or schema name reaching these
 * statements is concatenated into SQL. This guard is the only thing between the environment and the
 * query text, so it rejects rather than escapes. Names are left UNQUOTED because that is the form
 * the DSQL probe proved for AWS IAM GRANT; the pattern admits only names that fold to themselves.
 */
const SAFE_IDENTIFIER = /^[a-z_][a-z0-9_]*$/;

export function assertSafeIdentifier(name: string): string {
  if (!SAFE_IDENTIFIER.test(name)) {
    throw new Error(`unsafe identifier: ${JSON.stringify(name)}`);
  }
  return name;
}

/**
 * The role migrations, the copy and the reset connect as, which OWNS every table. A string literal
 * rather than an import of DSQL_ADMIN_USER (./migrate-runner), because that module imports this one:
 * importing it back would be a cycle, and would pull pg and the DSQL adapter into this leaf. Keep
 * the two values equal.
 */
const ADMIN_USER = "admin";

/** Inlined into a string literal by AWS IAM GRANT, so a quote must be impossible, not escaped. */
const IAM_ROLE_ARN = /^arn:aws:iam::\d{12}:role\/[A-Za-z0-9+=,.@_\/-]+$/;

export function assertIamRoleArn(arn: string): string {
  if (!IAM_ROLE_ARN.test(arn)) {
    throw new Error(`not an IAM role ARN: ${JSON.stringify(arn)}`);
  }
  return arn;
}

export function grantStatements(roles: GrantRoles): string[] {
  const schema = assertSafeIdentifier(roles.schema ?? "public");
  const app = assertSafeIdentifier(roles.app);
  const purge = assertSafeIdentifier(roles.purge);
  if (app === purge) {
    // The purge grant below would hand DELETE on audit_events straight back to the app role.
    throw new Error(`the app and purge roles must differ (both are ${app})`);
  }
  if (app === ADMIN_USER || purge === ADMIN_USER) {
    // Every statement below would name the connected owner, and a REVOKE against a table's own
    // owner is a no-op, so the audit_events append-only guarantee would be silently void.
    throw new Error(`neither the app nor the purge role may be ${ADMIN_USER}, which owns every table`);
  }
  return [
    ...(schema === "public" ? [] : [`GRANT USAGE ON SCHEMA ${schema} TO ${app}, ${purge}`]),
    `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ${schema} TO ${app}`,
    // No FOR ROLE: the default privileges attach to the connected role, which is the role that
    // creates every table (admin on DSQL, the local superuser on Docker Postgres).
    `ALTER DEFAULT PRIVILEGES IN SCHEMA ${schema} GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${app}`,
    // audit_events is append-only (spec section 5.1). This MUST come after both statements above,
    // which hand UPDATE and DELETE to the app role; a revoke placed earlier would be undone on the
    // next deploy. A tenant with audit rows cannot be deleted either, because the foreign key is
    // ON DELETE RESTRICT (a cascade would bypass these privileges, spec P4).
    `REVOKE UPDATE, DELETE ON ${schema}.audit_events FROM ${app}`,
    `GRANT SELECT, DELETE ON ${schema}.audit_events TO ${purge}`,
  ];
}

async function roleExists(client: SqlExecutor, role: string): Promise<boolean> {
  const { rows } = await client.query("SELECT 1 FROM pg_roles WHERE rolname = $1", [role]);
  return rows.length > 0;
}

async function iamMappingExists(client: SqlExecutor, role: string, arn: string): Promise<boolean> {
  const { rows } = await client.query(
    "SELECT 1 FROM sys.iam_pg_role_mappings WHERE pg_role_name = $1 AND arn = $2",
    [role, arn],
  );
  return rows.length > 0;
}

/**
 * Creates both roles WITH LOGIN when absent, applies grantStatements, then maps both roles to the
 * task role (appIamRoleArn). The mapping is issued only when sys.iam_pg_role_mappings lacks it,
 * because this runs on every deploy. Everything is validated before the first statement runs.
 */
export async function applyGrants(client: SqlExecutor, roles: GrantRoles): Promise<void> {
  const statements = grantStatements(roles);
  const arn = roles.appIamRoleArn === null ? null : assertIamRoleArn(roles.appIamRoleArn);

  for (const role of [roles.app, roles.purge]) {
    if (!(await roleExists(client, role))) {
      await client.query(`CREATE ROLE ${role} WITH LOGIN`);
    }
  }
  for (const statement of statements) {
    await client.query(statement);
  }
  if (arn === null) return;
  for (const role of [roles.app, roles.purge]) {
    if (!(await iamMappingExists(client, role, arn))) {
      await client.query(`AWS IAM GRANT ${role} TO '${arn}'`);
    }
  }
}

/**
 * Read by db:migrate. On DSQL a missing DATABASE_APP_IAM_ROLE_ARN would leave both roles with no IAM
 * mapping, so the web tier could not connect at all; that fails here, before any statement runs,
 * instead of at the first request after the deploy.
 */
export function grantRolesFromEnv(env: NodeJS.ProcessEnv): GrantRoles {
  const appIamRoleArn = env.DATABASE_APP_IAM_ROLE_ARN || null;
  if (env.DSQL_ENDPOINT && appIamRoleArn === null) {
    throw new Error(
      "DATABASE_APP_IAM_ROLE_ARN is not set. On DSQL the app and purge roles connect only through " +
        "an AWS IAM GRANT to the task role, so db:migrate refuses to run without it.",
    );
  }
  return {
    app: env.DATABASE_APP_ROLE || "opsybots_app",
    purge: env.DATABASE_PURGE_ROLE || "opsybots_purge",
    appIamRoleArn,
  };
}
