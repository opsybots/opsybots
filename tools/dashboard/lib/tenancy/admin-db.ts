// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { Pool } from "pg";
import { drizzle } from "drizzle-orm/node-postgres";
import { drizzle as drizzleDsql } from "@aws/aurora-dsql-drizzle";
import { POOL_CONNECTION_TIMEOUT_MS, resolveDbTarget, type TenancyDb } from "./db";
import { DSQL_ADMIN_USER } from "./migrate-runner";
import * as schema from "./schema";

export interface AdminDb {
  db: TenancyDb;
  /** Ends the pool. The operator scripts are one-shot processes, so every path must call this. */
  close(): Promise<void>;
}

/**
 * The control-plane database for the operator scripts (db:add-member, db:remove-account), as
 * admin.
 *
 * The same rule as db:migrate: DSQL whenever DSQL_ENDPOINT is set, with an IAM token signed as the
 * admin role, so a stray DATABASE_URL beside it is never reached. DATABASE_URL is for local Docker Postgres, and resolveDbTarget refuses it
 * under NODE_ENV=production. An operator runs these scripts from a laptop with `pnpm`, with
 * DSQL_ENDPOINT set in the shell and DATABASE_URL unset (DSQL_ENDPOINT wins if both are set), and
 * with DOTENV_CONFIG_PATH=/dev/null: each script's `import "dotenv/config"` fills any variable the
 * shell left unset from tools/dashboard/.env, so a local .env could otherwise supply production
 * values.
 *
 * Opening connects nothing, so a missing variable throws here, before the caller's first side effect.
 */
export function openAdminDb(env: NodeJS.ProcessEnv): AdminDb {
  const target = resolveDbTarget(env, DSQL_ADMIN_USER);
  // The app's connect timeout: a connect that hangs fails instead of holding the script open.
  const connectionTimeoutMillis = POOL_CONNECTION_TIMEOUT_MS;
  if (target.kind === "dsql") {
    const db = drizzleDsql({
      connection: { host: target.host, user: target.user, connectionTimeoutMillis },
      schema,
    });
    return { db, close: () => db.$client.end() };
  }
  const pool = new Pool({ connectionString: target.connectionString, connectionTimeoutMillis });
  return { db: drizzle(pool, { schema }), close: () => pool.end() };
}
