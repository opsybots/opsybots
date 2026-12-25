// SPDX-License-Identifier: Apache-2.0
import "dotenv/config";
import { openAdminDb } from "@/lib/tenancy/admin-db";
import {
  decodeBackup,
  encodeBackup,
  findTenantsForAccount,
  readAccountBackup,
  removeAccount,
  restoreAccount,
} from "@/lib/tenancy/account-removal";

// Usage:
//   pnpm db:remove-account --account <12 digits> [--tenant <uuid>]           dry run
//   pnpm db:remove-account --account <12 digits> [--tenant <uuid>] --apply   remove, print ACCOUNT_BACKUP=
//   pnpm db:remove-account --restore <ACCOUNT_BACKUP value>                  put a removed account back
// Removes one connection row, with its scope grants, schedule rows and Slack channel ticks, and puts
// it back from the backup. A channel changed since the removal does not get the account back. It
// touches no CloudFormation stack and no S3 data. Run it from tools/dashboard with pnpm, with
// DSQL_ENDPOINT set in the shell and AWS credentials for the install's account; the backup line
// prints in that terminal, so copy it somewhere durable before going on. The dotenv import above
// fills any variable the shell left unset from tools/dashboard/.env, so also set
// DOTENV_CONFIG_PATH=/dev/null, or a local .env can supply production values.
// Reads and writes DSQL as admin whenever DSQL_ENDPOINT is set (lib/tenancy/admin-db.ts).

function arg(argv: readonly string[], name: string): string | undefined {
  const i = argv.indexOf(`--${name}`);
  if (i < 0) return undefined;
  const value = argv[i + 1];
  return value === undefined || value.startsWith("--") ? undefined : value;
}
function flag(argv: readonly string[], name: string): boolean {
  return argv.includes(`--${name}`);
}

export async function main(argv: readonly string[], env: NodeJS.ProcessEnv): Promise<void> {
  const { db, close } = openAdminDb(env);
  try {
    const restore = arg(argv, "restore");
    if (restore) {
      const backup = decodeBackup(restore);
      const { skippedSlackChannels: skipped } = await restoreAccount(db, backup);
      console.log(
        `✓ restored account ${backup.account.accountId} to tenant ${backup.account.tenantId} ` +
          `(${backup.grants.length} grant(s), ${backup.schedules.length} schedule row(s), ` +
          `${(backup.slackTicks?.length ?? 0) - skipped} Slack channel(s))`,
      );
      if (skipped > 0) {
        console.log(
          `${skipped} Slack channel(s) were changed or removed since the account was removed, so ` +
            "they were left as they are. Check the channels under Settings, Notifications, and " +
            "add the account again where it still belongs.",
        );
      }
      return;
    }

    const accountId = arg(argv, "account");
    if (!accountId || !/^\d{12}$/.test(accountId)) {
      throw new Error("pass --account <12-digit AWS account id>, or --restore <backup>");
    }
    let tenantId = arg(argv, "tenant");
    if (!tenantId) {
      const tenantIds = await findTenantsForAccount(db, accountId);
      if (tenantIds.length !== 1) {
        throw new Error(
          `account ${accountId} is connected on ${tenantIds.length} tenant(s) ` +
            `[${tenantIds.join(", ")}]; pass --tenant <uuid>`,
        );
      }
      tenantId = tenantIds[0]!;
    }

    if (!flag(argv, "apply")) {
      const backup = await readAccountBackup(db, tenantId, accountId);
      if (!backup) throw new Error(`no connected account ${accountId} on tenant ${tenantId}`);
      const a = backup.account;
      console.log(
        `DRY RUN: would remove ${a.accountId} "${a.label}" from tenant ${tenantId}: ` +
          `prefix=${a.resourcePrefix} status=${a.status}, ` +
          `${backup.grants.length} scope grant(s), ${backup.schedules.length} schedule row(s), ` +
          `${backup.slackTicks?.length ?? 0} Slack channel(s). ` +
          "Findings in S3 are untouched. Re-run with --apply.",
      );
      return;
    }

    const backup = await removeAccount(db, tenantId, accountId);
    if (!backup) throw new Error(`no connected account ${accountId} on tenant ${tenantId}`);
    console.log(`✓ removed ${accountId} from tenant ${tenantId}`);
    console.log(`ACCOUNT_BACKUP=${encodeBackup(backup)}`);
  } finally {
    await close();
  }
}

// With or without .ts: tsx runs an extensionless path too, and a guard that missed it would exit 0
// having done nothing.
const isMain = /(^|[\\/])db-remove-account(\.ts)?$/.test(process.argv[1] ?? "");
if (isMain) {
  main(process.argv, process.env).catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
