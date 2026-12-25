// SPDX-License-Identifier: Apache-2.0
import "dotenv/config";
import { parseAccounts } from "@/lib/multiaccount/registry";
import { getDb, type TenancyDb } from "@/lib/tenancy/db";
import { tenants } from "@/lib/tenancy/schema";
import { makeAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { kmsCrypto, type SecretCrypto } from "@/lib/tenancy/crypto";
import { accountToInput } from "@/lib/tenancy/import";
import { INSTALL_TENANT_ID } from "@/lib/install/constants";
import { SYSTEM_SCOPE } from "@/lib/auth/viewer-scope";

/**
 * pnpm db:import: the accounts in OPSYBOTS_ACCOUNTS into the install tenant, the one organization
 * ensureInstall (pnpm install:bootstrap) accepts. The tenant is created when it is missing, exactly
 * as db:seed creates it, and an account that is already imported is skipped.
 */
export async function main(
  env: NodeJS.ProcessEnv = process.env,
  deps: { db?: TenancyDb; crypto?: SecretCrypto } = {},
): Promise<void> {
  const accounts = parseAccounts(env.OPSYBOTS_ACCOUNTS);
  if (accounts.length === 0) {
    console.log("OPSYBOTS_ACCOUNTS empty/unset, nothing to import");
    return;
  }
  const db = deps.db ?? getDb();
  await db
    .insert(tenants)
    .values({ id: INSTALL_TENANT_ID, name: "dev" })
    .onConflictDoNothing({ target: tenants.id });

  const repo = makeAccountsRepo({ db, crypto: deps.crypto ?? kmsCrypto });
  const existing = new Set(
    (await repo.listOptionsForTenant(INSTALL_TENANT_ID, SYSTEM_SCOPE)).map((a) => a.accountId),
  );
  for (const acc of accounts) {
    if (existing.has(acc.accountId)) {
      console.log(`  skip ${acc.accountId} (already imported)`);
      continue;
    }
    await repo.create(INSTALL_TENANT_ID, accountToInput(acc));
    console.log(`  imported ${acc.accountId} (${acc.label})`);
  }
  console.log(`✓ import complete into tenant ${INSTALL_TENANT_ID}`);
}

// With or without .ts: tsx runs an extensionless path too, and a guard that missed it would exit 0
// having done nothing.
const isMain = /(^|[\\/])db-import(\.ts)?$/.test(process.argv[1] ?? "");
if (isMain) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
