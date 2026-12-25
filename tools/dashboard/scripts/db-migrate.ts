// SPDX-License-Identifier: Apache-2.0
import "dotenv/config";
import { runMigrations } from "../lib/tenancy/migrate-runner";

/**
 * Applies the schema and re-applies the database roles' grants (#350, serverless Phase 1).
 *
 * DSQL whenever DSQL_ENDPOINT is set, as admin. An install does not run this file: the install
 * function's Prepare step (scripts/lambda-install.ts) calls the same runMigrations. Local Docker
 * Postgres through DATABASE_URL only when DSQL_ENDPOINT is absent.
 */
runMigrations(process.env, (m) => console.log(m)).catch((e) => {
  console.error(e);
  process.exit(1);
});
