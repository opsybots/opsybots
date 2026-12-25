// SPDX-License-Identifier: Apache-2.0
import { OPS_EVENTS } from "@/lib/observability/ops-event";
import type { StoredAccountVersion } from "@/lib/updates/account-versions";
import { UPDATE_CHECK_LEASE_KEY, UPDATE_CHECK_OFF_LEASE_KEY, nextUpdateCheckTtl } from "./cadence";
import type { UpdateCheckOutcome } from "./client";

/**
 * THE `update_check` JOB, the daily update check (check-in and updates spec, section 4.3). The
 * second job of the jobs pass, after the sweep and before the prunes and the report chain. It is
 * jobs-reachable code, so it imports nothing from `next/*`, and every effect is injected (`live.ts` is the wiring).
 *
 * The pass fires every ten minutes; a `job_leases` marker says whether this run is due:
 *
 * - marker active, and this dashboard version wrote the stored account list over exactly the
 *   accounts connected now: nothing to do;
 * - marker active, but an older version wrote the list, or an account was connected or removed
 *   since (spec 4.4): read the accounts again (so the update notice's "N accounts left" follows a
 *   dashboard update or a new account within minutes), nothing else;
 * - no marker: the check (download the release index and store it), then the accounts, then the
 *   marker for as long as `nextUpdateCheckTtl` says.
 *
 * With checks turned off (`checksOn` false, the stack's CheckForUpdates) the check is left out and the
 * rest is the same, under a marker of its own: the accounts are the customer's own, and the page still
 * needs their versions.
 *
 * The check and the account read are independent, and so are their failures. `runUpdateCheck` turns
 * every network problem into its outcome, so the check itself does not throw. The account read can
 * (the database, or a KMS decrypt in the account list), and when it does the marker still follows
 * the CHECK's own outcome: it is set, and only then is the refresh's error thrown for the pass to
 * report as `update_check_failure`. The next pass sees an active marker and an out-of-date account list,
 * reads the accounts only, and never downloads the index early. Only a defect in the check, or
 * a failure writing the marker itself, stops a run that should set a marker from setting it.
 */

export interface UpdateCheckJobDeps {
  now(): Date;
  /** The running build's version, "vX.Y.Z". */
  version: string;
  /** Whether this install may download the release index (`updateChecksOn`). */
  checksOn: boolean;
  /** Is an unexpired marker held under this key? */
  leaseActive(key: string): Promise<boolean>;
  /** Hold the key for `ttlMs`. A no-op while an earlier marker under it is still active. */
  startLease(key: string, ttlMs: number): Promise<void>;
  /** One run of the check. Never rejects. Called only when `checksOn`. */
  run(): Promise<UpdateCheckOutcome>;
  /** Each active connected account's lowest agent version, read through its reader role. */
  readAccounts(): Promise<StoredAccountVersion[]>;
  /** The dashboard version that wrote the stored account list, or null when none has. */
  accountsReadBy(): Promise<string | null>;
  /** The AWS account ids in the stored account list, or null when none is stored or it cannot be read. */
  storedAccountIds(): Promise<string[] | null>;
  /** The AWS account ids of the active connected accounts: a cheap list, with no decrypt and no AWS call. */
  connectedAccountIds(): Promise<string[]>;
  writeAccounts(entries: StoredAccountVersion[], readBy: string, at: Date): Promise<void>;
  log: { info(event: string, detail: Record<string, unknown>): void };
}

export type UpdateCheckJobResult = { skipped: true } | { skipped: false; detail: Record<string, unknown> };

/** Read every account's agent versions and store them under the running version. Returns how many were stored. */
async function refreshAccounts(deps: UpdateCheckJobDeps): Promise<number> {
  const entries = await deps.readAccounts();
  await deps.writeAccounts(entries, deps.version, deps.now());
  return entries.length;
}

/**
 * Is the stored account list current: written by this dashboard version, over exactly the accounts
 * connected now? Asked on every pass the marker holds off, so the version is compared first and the
 * connected accounts are listed only when it matches.
 */
async function accountsCurrent(deps: UpdateCheckJobDeps): Promise<boolean> {
  if ((await deps.accountsReadBy()) !== deps.version) return false;
  const stored = await deps.storedAccountIds();
  if (stored === null) return false;
  const connected = new Set(await deps.connectedAccountIds());
  const storedSet = new Set(stored);
  return storedSet.size === connected.size && [...storedSet].every((id) => connected.has(id));
}

/** How the account refresh of one run ended: how many accounts were stored, or what it threw. */
export type AccountsRefresh = { ok: true; read: number } | { ok: false; error: unknown };

/**
 * What a run is reported as: the outcome's own fields and a count of accounts. NEVER an account id.
 * The error string names a step and an error NAME only. `accountsRead` is null when the refresh
 * failed, which is not the same as zero accounts.
 */
function reported(outcome: UpdateCheckOutcome, accountsRead: number | null): Record<string, unknown> {
  return {
    index: outcome.index,
    error: outcome.error,
    accountsRead,
  };
}

/**
 * One run of the check and one account refresh, with the marker line, and no cadence marker read or
 * set. The daily job calls it when the marker is absent, and Check now calls it on a click.
 *
 * This is the one place a check starts, for the job and for Check now, so it is the one place that
 * leaves it out when checks are off.
 *
 * The accounts are read even when the check failed: they are independent, and the update notice
 * needs them either way. The reverse holds too: a refresh that throws does not hide the check's
 * outcome. It is returned beside the outcome (`accounts.ok === false`) for the
 * caller to decide what to do with, and the marker line still says what the check did, with
 * `accountsRead: null`. The marker line says `update_check_failed` for any run that recorded an error,
 * including an index that arrived but was not accepted, so a quietly rejected index is never
 * reported as a clean run.
 */
export async function checkAndReadAccounts(
  deps: UpdateCheckJobDeps,
): Promise<{ outcome: UpdateCheckOutcome; accounts: AccountsRefresh }> {
  const outcome: UpdateCheckOutcome = deps.checksOn ? await deps.run() : { index: "off", error: null };
  let accounts: AccountsRefresh;
  try {
    accounts = { ok: true, read: await refreshAccounts(deps) };
  } catch (error) {
    accounts = { ok: false, error };
  }
  deps.log.info(
    outcome.error === null ? OPS_EVENTS.updateCheckOk : OPS_EVENTS.updateCheckFailed,
    reported(outcome, accounts.ok ? accounts.read : null),
  );
  return { outcome, accounts };
}

export async function updateCheckJob(deps: UpdateCheckJobDeps): Promise<UpdateCheckJobResult> {
  const marker = deps.checksOn ? UPDATE_CHECK_LEASE_KEY : UPDATE_CHECK_OFF_LEASE_KEY;
  if (await deps.leaseActive(marker)) {
    if (await accountsCurrent(deps)) return { skipped: true };
    return { skipped: false, detail: { accountsRead: await refreshAccounts(deps) } };
  }

  const { outcome, accounts } = await checkAndReadAccounts(deps);
  // The marker follows the check's own outcome, whatever became of the account refresh.
  await deps.startLease(marker, nextUpdateCheckTtl(outcome));
  // Thrown only now, so the pass reports update_check_failure and the next pass finds the marker.
  if (!accounts.ok) throw accounts.error;
  return { skipped: false, detail: reported(outcome, accounts.read) };
}
