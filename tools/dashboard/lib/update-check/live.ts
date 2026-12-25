// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { sql } from "drizzle-orm";
import { describeAgentLambda } from "@/lib/aws/lambda";
import { GENERATED_DEFAULT_ARTIFACT_VERSION, ONBOARDING_AGENTS_DATA } from "@/lib/agents.generated";
import { SYSTEM_SCOPE } from "@/lib/auth/viewer-scope";
import { INSTALL_TENANT_ID } from "@/lib/install/constants";
import { contextForAccount } from "@/lib/multiaccount/context";
import { logOpsInfo, logSystemError, OPS_EVENTS } from "@/lib/observability/ops-event";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { getDb, type TenancyDb } from "@/lib/tenancy/db";
import { claimLease } from "@/lib/tenancy/job-lock";
import { readAccountVersions } from "@/lib/updates/account-versions";
import { makeReleaseCheckRepo } from "@/lib/updates/release-check-repo";
import { runUpdateCheck, type UpdateCheckClientDeps, type UpdateCheckOutcome } from "./client";
import { checkAndReadAccounts, type UpdateCheckJobDeps } from "./job";
import { updateChecksOn } from "./setting";

/**
 * THE UPDATE CHECK'S LIVE WIRING (check-in and updates spec, section 4.3): the real database and
 * cross-account reads behind `updateCheckJob`, and the one function Check now calls. Jobs-reachable,
 * so nothing here may import `next/*`: that is why the account reads go through `describeAgentLambda`
 * and `contextForAccount` directly, not through `lib/fleet/account-health.ts`, which imports
 * `next/headers`.
 */

/**
 * Is an unexpired marker held under `key`? The read half of `lib/brief-save-backoff.ts`'s marker,
 * which is a `job_leases` row for the same reason here: it needs no migration. The database clock
 * decides, as it does for `claimLease`.
 */
async function leaseActive(db: TenancyDb, key: string): Promise<boolean> {
  const { rows } = await db.execute<{ active: number }>(sql`
    select 1 as active from job_leases
    where name = ${key} and expires_at > now()`);
  return rows.length > 0;
}

/** The client's dependencies. Built per run, so the region is read when the run starts. */
function clientDeps(repo: ReturnType<typeof makeReleaseCheckRepo>): UpdateCheckClientDeps {
  return {
    fetch: (input, init) => fetch(input, init),
    now: () => new Date(),
    // A deployed function always has AWS_REGION. The fallback is for a local run.
    region: process.env.AWS_REGION ?? "us-east-1",
    store: repo,
  };
}

export function liveUpdateCheckJobDeps(): UpdateCheckJobDeps {
  const db = getDb();
  const repo = makeReleaseCheckRepo(db);
  return {
    now: () => new Date(),
    version: GENERATED_DEFAULT_ARTIFACT_VERSION,
    checksOn: updateChecksOn(),
    leaseActive: (key) => leaseActive(db, key),
    async startLease(key, ttlMs) {
      await claimLease(db, key, ttlMs);
    },
    run: () => runUpdateCheck(clientDeps(repo)),
    async readAccounts() {
      const accounts = await getAccountsRepo().listForTenant(INSTALL_TENANT_ID, SYSTEM_SCOPE);
      return readAccountVersions(
        accounts,
        ONBOARDING_AGENTS_DATA.map((agent) => agent.id),
        (account, agentId) => describeAgentLambda(agentId, contextForAccount(account)),
        new Date(),
      );
    },
    async accountsReadBy() {
      return (await repo.read())?.accountsReadBy ?? null;
    },
    async storedAccountIds() {
      return (await repo.read())?.accounts?.map((entry) => entry.awsAccountId) ?? null;
    },
    async connectedAccountIds() {
      // The switcher's list: the same active accounts readAccounts reads, with no ExternalId decrypt,
      // so a pass the marker holds off costs one query, not a KMS call per account.
      const options = await getAccountsRepo().listOptionsForTenant(INSTALL_TENANT_ID, SYSTEM_SCOPE);
      return options.map((option) => option.accountId);
    },
    writeAccounts: (entries, readBy, at) => repo.writeAccounts(entries, readBy, at),
    log: { info: logOpsInfo },
  };
}

/**
 * Check now (spec 4.3): the same check and account refresh the daily job runs, once, whatever the
 * cadence marker says, resolving with what the check did. It reads and sets neither the daily marker
 * nor Check now's own: the once-a-minute limit belongs to the caller.
 *
 * A refresh of the account versions that throws does not hide the outcome: it is logged by error
 * NAME as `update_check_failure` (the event the daily job's failure raises, so one filter covers both)
 * with `via: "check-now"`, and the outcome still resolves. The only rejection left is `getDb()`
 * throwing when the database is not configured, before anything has run.
 */
export async function runUpdateCheckNow(): Promise<UpdateCheckOutcome> {
  const { outcome, accounts } = await checkAndReadAccounts(liveUpdateCheckJobDeps());
  if (!accounts.ok) logSystemError(OPS_EVENTS.updateCheckFailure, accounts.error, { via: "check-now" });
  return outcome;
}
