// SPDX-License-Identifier: Apache-2.0
// Same first line as every other script here. It reads a .env file when one exists and never
// overrides a variable the shell already set. It does NOT read .env.local, so pass the database and
// Cognito settings in the shell, as for the db:* scripts.
import "dotenv/config";
import { ensureInstall } from "@/lib/install/bootstrap";
import { describeInstall, parseBootstrapArgs } from "@/lib/install/bootstrap-cli";
import { getCognitoAdmin } from "@/lib/people/cognito-admin";
import { closePool, getDb } from "@/lib/tenancy/db";

/**
 * pnpm run install:bootstrap --org "<organization name>" --admin-email <email>
 *
 * Runs the install bootstrap (lib/install/bootstrap.ts, spec 4.4) by hand: the customer edition's
 * organization and its first admin. Sub-project E runs the same ensureInstall from the stack's
 * install step; this is the local-development way in.
 *
 * Connects through getDb(), so through resolveDbTarget: Aurora DSQL with IAM authentication when
 * DSQL_ENDPOINT is set, DATABASE_URL only outside production. Never a raw DATABASE_URL pool.
 *
 * Creates a real Cognito login in the pool COGNITO_USER_POOL_ID names, and Cognito emails it a
 * temporary password. Point it at a development pool, never the production one.
 */
async function main(): Promise<void> {
  const args = parseBootstrapArgs(process.argv.slice(2));
  const result = await ensureInstall(
    { db: getDb(), cognito: getCognitoAdmin() },
    { organizationName: args.organizationName, adminEmail: args.adminEmail },
  );
  for (const line of describeInstall(result, args.adminEmail)) console.log(line);
}

// exitCode rather than process.exit, as in scripts/run-jobs.ts: once the pool is closed Node exits
// on its own and flushes the output on the way out.
main()
  .catch((e: unknown) => {
    console.error(e instanceof Error ? e.message : String(e));
    process.exitCode = 1;
  })
  .finally(async () => {
    await closePool().catch((e: unknown) => console.error("closePool failed:", e));
  });
