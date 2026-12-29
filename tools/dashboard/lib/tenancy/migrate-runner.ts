// SPDX-License-Identifier: Apache-2.0
import { Pool } from "pg";
import { drizzle, migrate, withRetry, type AwsDsqlMigrationResult } from "@aws/aurora-dsql-drizzle";
import { resolveDbTarget } from "./db";
import { applyGrants, grantRolesFromEnv } from "./app-role";
import { applyPostgresCompatible, type SqlExecutor } from "./migrations-compat";

export const MIGRATIONS_FOLDER = "drizzle";

/** The DSQL role migrations run as. The connector signs an admin token only for this exact name. */
export const DSQL_ADMIN_USER = "admin";

/** The adapter's migrate() reports a failure in its result instead of throwing. Make it throw. */
export function assertMigrationSucceeded(result: AwsDsqlMigrationResult): void {
  if (result.success) return;
  const { migrationName, statementIndex, message } = result.error;
  throw new Error(`migration ${migrationName} failed at statement ${statementIndex}: ${message}`);
}

/**
 * `client`, sending a statement again when DSQL refuses it over a conflict (SQLSTATE 40001).
 *
 * For statements that change the schema or its privileges, which can lose to DSQL itself: after a
 * write it analyzes the table in a background job, at a time nobody chooses, and that job updates
 * the same catalog rows a GRANT or a DROP does. A refused statement did nothing, so it is safe to
 * repeat. The adapter's migrator retries its own statements the same way, with the same withRetry.
 *
 * Each statement must be its own transaction: repeating one from the middle of a transaction would
 * lose the statements before it.
 */
export function retryConflicts(client: SqlExecutor): SqlExecutor {
  return { query: (sql, params) => withRetry(() => client.query(sql, params)) };
}

/**
 * What a migrate run applied, as a value a caller can check instead of parsing a log tail. Both
 * callers, db:migrate and the install function's Prepare (scripts/lambda-install.ts), log the run
 * and ignore it. Grants have no count: they are re-applied in full on every run, so a resolved
 * promise is the whole answer for them.
 */
export type MigrationResult =
  | { kind: "dsql"; appliedStatements: number }
  | { kind: "postgres"; appliedFiles: number };

/**
 * The migrate path, shared by db:migrate and the install function's Prepare
 * (scripts/lambda-install.ts): apply the schema, then re-apply the grants in the same process so
 * the two can never be out of step (#350).
 *
 * DSQL (DSQL_ENDPOINT set): the adapter's migrator, untransformed, as admin; it waits on every
 * asynchronous index build and resumes from its tracking table after a failure.
 * Local Postgres (DATABASE_URL only): the compat transform, recording applied files so a re-run
 * is a no-op.
 */
export async function runMigrations(
  env: NodeJS.ProcessEnv,
  log: (message: string) => void,
): Promise<MigrationResult> {
  // Before connecting: a missing IAM role ARN on DSQL must fail with nothing applied.
  const roles = grantRolesFromEnv(env);
  const target = resolveDbTarget(env, DSQL_ADMIN_USER);

  if (target.kind === "dsql") {
    const db = drizzle({ connection: { host: target.host, user: target.user, max: 1 } });
    let appliedStatements: number;
    try {
      const result = await migrate(db, { migrationsFolder: MIGRATIONS_FOLDER });
      assertMigrationSucceeded(result);
      appliedStatements = result.appliedStatements;
      log(`migrations applied on DSQL (${appliedStatements} new statements)`);
      await applyGrants(retryConflicts(db.$client), roles);
      log(`grants applied to ${roles.app} and ${roles.purge}`);
    } finally {
      await db.$client.end().catch((e: unknown) => console.error("pool.end failed:", e));
    }
    return { kind: "dsql", appliedStatements };
  }

  const pool = new Pool({ connectionString: target.connectionString, max: 1 });
  let appliedFiles: number;
  try {
    const applied = await applyPostgresCompatible(pool, MIGRATIONS_FOLDER, { track: true });
    appliedFiles = applied.appliedFiles.length;
    log(`migrations applied on Postgres (${appliedFiles} new files)`);
    await applyGrants(pool, roles);
    log(`grants applied to ${roles.app} and ${roles.purge}`);
  } finally {
    await pool.end().catch((e: unknown) => console.error("pool.end failed:", e));
  }
  return { kind: "postgres", appliedFiles };
}
