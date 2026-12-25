// SPDX-License-Identifier: Apache-2.0
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

/**
 * The one Postgres-compatible way to apply the committed migrations (serverless Phase 1).
 *
 * Migrations are written for Aurora DSQL: `CREATE INDEX ASYNC`, foreign keys added `NOT VALID`,
 * one statement per breakpoint. Postgres has no ASYNC index build, and a NOT VALID constraint there
 * stays unvalidated forever, so PGlite (the test harness) and a local Docker Postgres
 * (`pnpm db:migrate`) apply them through this transform instead. Real DSQL applies the files
 * UNtransformed through the adapter's migrate(), so neither path can hide a defect in the other: a
 * statement DSQL rejects fails the DSQL integration job, and a statement Postgres rejects fails
 * this suite.
 *
 * The transform only ever REMOVES those two keywords. Removing ASYNC makes the index build inline;
 * removing NOT VALID validates the constraint immediately, which on an empty or consistent
 * database is the same end state DSQL reaches after VALIDATE CONSTRAINT.
 */

export const STATEMENT_BREAKPOINT = "--> statement-breakpoint";

/** Anything that runs one SQL statement: a pg Pool or Client, a PGlite, or the adapter's pool. */
export interface SqlExecutor {
  query(sql: string, params?: unknown[]): Promise<{ rows: Record<string, unknown>[] }>;
}

const CREATE_INDEX_ASYNC = /\b(CREATE(?:\s+UNIQUE)?\s+INDEX)\s+ASYNC\b/gi;
const NOT_VALID = /\s+NOT\s+VALID\b/gi;
const SAFE_SCHEMA_NAME = /^[a-z_][a-z0-9_]*$/;
const MIGRATION_FILE = /^\d{4}_.+\.sql$/;

/** Bookkeeping for the tracked path only (local db:migrate). Never created on DSQL or in the test seed. */
const TRACKING_TABLE = "public.__compat_migrations";

/** The statements in one migration file, in order, split exactly where drizzle-kit breaks them. */
export function splitStatements(sqlText: string): string[] {
  return sqlText
    .split(STATEMENT_BREAKPOINT)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/** Strips `ASYNC` after `CREATE [UNIQUE] INDEX`, and every `NOT VALID`. Nothing else changes. */
export function toPostgresCompatible(statement: string): string {
  return statement.replace(CREATE_INDEX_ASYNC, "$1").replace(NOT_VALID, "");
}

/**
 * Rewrites the quoted qualifier `"<from>".` to `"<to>".`, which is how drizzle-kit writes a foreign
 * key's referenced table. Unqualified names are left to the connection's search_path. Both names
 * are concatenated into SQL, so anything but a plain lower-case identifier is refused.
 */
export function renameSchema(statement: string, from: string, to: string): string {
  for (const name of [from, to]) {
    if (!SAFE_SCHEMA_NAME.test(name)) {
      throw new Error(`unsafe schema name: ${JSON.stringify(name)}`);
    }
  }
  return statement.split(`"${from}".`).join(`"${to}".`);
}

/** The migration files in `folder` (NNNN_*.sql basenames), in the order they apply. */
export function migrationFiles(folder: string): string[] {
  return readdirSync(folder)
    .filter((name) => MIGRATION_FILE.test(name))
    .sort();
}

/**
 * Applies every migration file in `folder`, statement by statement, through toPostgresCompatible.
 *
 * Untracked (the default) is for a database built fresh, such as the PGlite seed: every file runs.
 * `track: true` is for a long-lived local Postgres: applied file names are recorded in
 * public.__compat_migrations and skipped next time, so re-running `pnpm db:migrate` is a no-op.
 *
 * No transaction wraps a file, because `client` may be a pool whose statements land on different
 * connections. A failure therefore leaves the earlier statements of that file applied and the file
 * unrecorded; on a local database the fix is to recreate it. The error names the file and statement.
 */
export async function applyPostgresCompatible(
  client: SqlExecutor,
  folder: string,
  opts: { track?: boolean } = {},
): Promise<{ appliedFiles: string[] }> {
  const track = opts.track ?? false;
  const done = new Set<string>();
  if (track) {
    await client.query(
      `CREATE TABLE IF NOT EXISTS ${TRACKING_TABLE} (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`,
    );
    const { rows } = await client.query(`SELECT name FROM ${TRACKING_TABLE}`);
    for (const row of rows) done.add(String(row.name));
  }

  const appliedFiles: string[] = [];
  for (const file of migrationFiles(folder)) {
    if (done.has(file)) continue;
    const statements = splitStatements(readFileSync(path.join(folder, file), "utf8"));
    for (const [i, statement] of statements.entries()) {
      try {
        await client.query(toPostgresCompatible(statement));
      } catch (e) {
        const message = e instanceof Error ? e.message : String(e);
        throw new Error(`${file} statement ${i + 1} of ${statements.length} failed: ${message}`, {
          cause: e,
        });
      }
    }
    if (track) await client.query(`INSERT INTO ${TRACKING_TABLE} (name) VALUES ($1)`, [file]);
    appliedFiles.push(file);
  }
  return { appliedFiles };
}
