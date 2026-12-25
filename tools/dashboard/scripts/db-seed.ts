// SPDX-License-Identifier: Apache-2.0
import "dotenv/config";
import { getDb, type TenancyDb } from "@/lib/tenancy/db";
import { tenants } from "@/lib/tenancy/schema";
import { INSTALL_TENANT_ID } from "@/lib/install/constants";

/**
 * pnpm db:seed: the install's one organization, for local development. It carries the fixed
 * INSTALL_TENANT_ID, the only tenant ensureInstall (pnpm install:bootstrap) accepts, so the
 * bootstrap adopts a database seeded here instead of refusing it. Safe to run again: an existing
 * row is left as it is.
 */
export async function main(deps: { db?: TenancyDb } = {}): Promise<void> {
  const db = deps.db ?? getDb();
  const inserted = await db
    .insert(tenants)
    .values({ id: INSTALL_TENANT_ID, name: "dev" })
    .onConflictDoNothing({ target: tenants.id })
    .returning({ id: tenants.id });
  console.log(
    inserted.length > 0
      ? `✓ seeded the install tenant ${INSTALL_TENANT_ID} (dev).`
      : `install tenant ${INSTALL_TENANT_ID} already present; nothing to seed`,
  );
}

// With or without .ts: tsx runs an extensionless path too, and a guard that missed it would exit 0
// having done nothing.
const isMain = /(^|[\\/])db-seed(\.ts)?$/.test(process.argv[1] ?? "");
if (isMain) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
