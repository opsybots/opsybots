// SPDX-License-Identifier: Apache-2.0
import { DASHBOARD_SETTING_LABELS } from "@/lib/updates/dashboard-stack";
import type { ReleaseLine } from "@/lib/updates/release-line";
import { SUCCESS, failed, messageOf, type CfnEvent, type CfnOutcome } from "./cfn";
import { compareRelease, lineOf, parseRelease, type Release } from "./versions";

/**
 * The Prepare custom resource (customer-edition install package spec 4.6): everything that must
 * happen before the web and jobs functions take new code, in an order where a refusal changes
 * nothing.
 *
 * Create: refuse a broken package; migrate; copy the assets.
 * Update: pass a rollback through; refuse a downgrade; refuse an update from a release older than
 * OLDEST_UPDATE_SOURCE; refuse a broken package; migrate; copy the assets. An update from a version
 * that took a LicenseKey carries one in its old properties, and it is not read.
 * Delete: empty the assets bucket, never the database.
 *
 * The checks run before the migrations on a create too (the spec lists the migrations first there):
 * none of them needs the database, and checking first means a refused create migrates nothing.
 *
 * A step the watchdog abandoned stops at its next write: cfn.ts's serve aborts the signal, and
 * Prepare checks it before each write (migrate, copyAssets). runMigrations is one call that
 * cannot be aborted, so a resumed abandoned Prepare that is already in it runs every remaining
 * migration and the grants; the migrator resumes from its tracking table, so a repeat is safe. The
 * Delete path's bucket emptying is not checked: it only ever runs while the stack itself is being
 * deleted.
 */
/**
 * The oldest release an update may come from: the oldest one whose code still runs on the database
 * this release leaves. A migration that drops a table or a column (the contract half of an
 * expand/contract change) can only run once nothing that is still serving reads what it drops, and
 * CloudFormation replaces the web and jobs functions only after Prepare answers, so for those
 * moments the OLD release's functions serve the migrated database. An update from a release older
 * than this would break them (errors during the update, and a broken dashboard if it then rolls back),
 * so Prepare refuses it before anything changes, and only this release's own Prepare can refuse a
 * jump to it. Each future drop migration raises this to the release that stopped reading what the
 * migration drops: 0003 dropped what v0.40.0 had stopped reading, so it is v0.40.0 here, and an
 * install on an older release updates to it first. Compared on its three numbers like every version
 * here, so a pre-release of it (v0.40.0-main.abc1234) is allowed.
 */
export const OLDEST_UPDATE_SOURCE = "v0.40.0";
const OLDEST_UPDATE_SOURCE_RELEASE: Release = (() => {
  const r = parseRelease(OLDEST_UPDATE_SOURCE);
  if (!r) throw new Error(`OLDEST_UPDATE_SOURCE ${OLDEST_UPDATE_SOURCE} is not a product version`);
  return r;
})();

export interface PrepareDeps {
  /** The RUNNING code's line: CloudFormation updates the install function before invoking Prepare. */
  releaseLine: ReleaseLine;
  isRollingBack(): Promise<boolean>;
  migrate(): Promise<void>;
  copyAssets(bucket: string): Promise<{ written: number; skipped: number }>;
  emptyAssets(bucket: string): Promise<number>;
  /** The nested agents stack's ARN, or null when this stack has no AgentsStack resource yet. */
  agentsStackId(): Promise<string | null>;
  /** The install tenant's row for this stack's own account, read before migrating; null when none. */
  installAccountRow(): Promise<{ status: string; managedByStack: string | null } | null>;
  /** S3 HeadBucket: a 404 is false, any other answer is true, a network failure throws. */
  bucketTaken(name: string): Promise<boolean>;
  log(message: string): void;
}

/** An active row this stack does not mark: the account is connected with agents of its own. */
export const OTHER_AGENTS_REFUSAL =
  "This AWS account is already connected to this dashboard with agents of its own. Update again with Scan this account " +
  "set to no. Those agents keep running and stay connected. Nothing was changed.";

/** A row in teardown or disconnect: the account page's own flow has to end before the stack takes the account. */
export const ACCOUNT_CHANGE_IN_PROGRESS_REFUSAL =
  "A teardown or disconnect of this AWS account is in progress in this dashboard. Finish it or cancel it on the " +
  "Accounts page, then update again. Nothing was changed.";

/** The statuses ACCOUNT_CHANGE_IN_PROGRESS_REFUSAL answers. */
const CHANGE_IN_PROGRESS: ReadonlySet<string> = new Set(["tearing_down", "disconnecting"]);

/**
 * IAM refused the AgentsStack read: without it no update can tell this stack's agents from others, so a create
 * refuses too, rather than succeed and then fail every later update.
 */
export function describeStackResourceRefusal(requestType: "Create" | "Update", error: unknown): string {
  const create = requestType === "Create";
  return (
    "This install function cannot read its own stack's AgentsStack resource (cloudformation:DescribeStackResource), " +
    `which Scan this account needs. ${create ? "Nothing was installed." : "Nothing was changed."} Allow that action on ` +
    `this stack for the install function's role, in the policy ${DASHBOARD_SETTING_LABELS.PermissionsBoundaryArn} names and in any service ` +
    `control policy, then ${create ? "create" : "update"} the stack again. The error was: ${messageOf(error)}`
  );
}

/** IAM's refusal of a call: CloudFormation's query API names it AccessDenied, other services AccessDeniedException. */
function isAccessDenied(e: unknown): boolean {
  const name = (e as { name?: unknown } | null)?.name;
  return name === "AccessDenied" || name === "AccessDeniedException";
}

export function bucketTakenRefusal(name: string): string {
  return (
    `The findings bucket name ${name} is already taken, by agents left from an earlier install or by another AWS ` +
    `account. Update again with Scan this account set to no, or set ${DASHBOARD_SETTING_LABELS.AgentsResourcePrefix} to another prefix. ` +
    "Nothing was changed."
  );
}

/** A create cannot be updated again (a failed one ends in ROLLBACK_COMPLETE), so its copy says to create again. */
export function bucketTakenCreateRefusal(name: string): string {
  return (
    `The findings bucket name ${name} is already taken, by agents left from an earlier install or by another AWS ` +
    `account. Create the stack again with Scan this account set to no, or with ${DASHBOARD_SETTING_LABELS.AgentsResourcePrefix} set to another ` +
    "prefix. Nothing was installed."
  );
}

function str(props: Record<string, unknown> | undefined, key: string): string {
  const v = props?.[key];
  return typeof v === "string" ? v : "";
}

export async function runPrepare(event: CfnEvent, deps: PrepareDeps, signal?: AbortSignal): Promise<CfnOutcome> {
  const version = str(event.ResourceProperties, "Version");
  const bucket = str(event.ResourceProperties, "AssetsBucket");

  if (event.RequestType === "Delete") {
    try {
      deps.log(`emptied ${await deps.emptyAssets(bucket)} objects from the assets bucket`);
    } catch (e) {
      deps.log(`could not empty the assets bucket, so its deletion will report why: ${messageOf(e)}`);
    }
    return SUCCESS;
  }
  // A create has nothing to roll back. caller.ts has already read the stack by now, on a create too, so
  // a boundary that denies DescribeStacks fails the create instead of stranding the first upgrade.
  if (event.RequestType === "Update" && (await deps.isRollingBack())) {
    deps.log("the stack is rolling back: the previous properties pass through unchanged");
    return SUCCESS;
  }

  const next = parseRelease(version);
  if (!next) return failed(`The template names no valid version (${JSON.stringify(version)}). Nothing was changed.`);
  const oldVersion = str(event.OldResourceProperties, "Version");
  const old = event.RequestType === "Update" ? parseRelease(oldVersion) : null;
  if (event.RequestType === "Update" && oldVersion && !old) {
    deps.log(
      `the previous version ${JSON.stringify(oldVersion)} is not a product version, so the downgrade and oldest-version checks are skipped; the package's own line is still checked`,
    );
  }
  if (old && compareRelease(next, old) < 0) {
    return failed(
      `This dashboard runs ${oldVersion}. ${version} is older: OpsyBots does not support moving a dashboard to an ` +
        "older version, because its database has been migrated forward. Nothing was changed.",
    );
  }
  if (old && compareRelease(old, OLDEST_UPDATE_SOURCE_RELEASE) < 0) {
    return failed(
      `This dashboard runs ${oldVersion}. ${version} drops database tables and columns that ${oldVersion} still reads, ` +
        `so it needs ${OLDEST_UPDATE_SOURCE} or later first. Update to ${OLDEST_UPDATE_SOURCE}, then to ${version}. ` +
        "Nothing was changed.",
    );
  }
  if (lineOf(next) !== deps.releaseLine.line) {
    return failed(
      `This package is broken: its template is for ${version}, on line ${lineOf(next)}, but the code it loaded is line ` +
        `${deps.releaseLine.line}. Nothing was changed. Use the template published with the version you want.`,
    );
  }

  // Scan this account is yes: refuse a second set of agents, or a findings bucket name that is taken,
  // before anything changes. After the version checks and the rollback pass-through, so it can never
  // answer FAILED during a rollback. It never reads stack_name: the wizard stores its default stack
  // name whatever the customer named the stack, and older rows hold null.
  const thisAccount = event.ResourceProperties?.ThisAccount;
  if (thisAccount !== undefined && thisAccount !== null) {
    const prefix =
      typeof thisAccount === "object" && !Array.isArray(thisAccount)
        ? (thisAccount as Record<string, unknown>).ResourcePrefix
        : undefined;
    if (typeof prefix !== "string" || prefix.trim() === "") {
      return failed("The ThisAccount property is malformed. Nothing was changed.");
    }
    // When AgentsStack exists it is this account's agents and Install rewrites the row: refuse nothing. A create
    // reads it too and discards the answer (it has no agents yet): the read is the point, so a permissions
    // boundary that denies it fails the create instead of every later update.
    let agents: string | null;
    try {
      agents = await deps.agentsStackId();
    } catch (e) {
      if (isAccessDenied(e)) return failed(describeStackResourceRefusal(event.RequestType, e));
      throw e;
    }
    if (event.RequestType === "Create") agents = null;
    if (agents === null) {
      if (event.RequestType === "Update") {
        const row = await deps.installAccountRow();
        if (row && CHANGE_IN_PROGRESS.has(row.status)) return failed(ACCOUNT_CHANGE_IN_PROGRESS_REFUSAL);
        // Only an active row is a set of agents of its own. A pending row is an onboarding nobody finished; a
        // disabled one was disconnected or lost its stack (the bucket check below still catches a kept bucket);
        // a row this stack marks is the retry of a failed "yes". Install's upsert reactivates the row.
        if (row && row.status === "active" && row.managedByStack !== event.StackId) {
          return failed(OTHER_AGENTS_REFUSAL);
        }
      }
      const name = `${prefix}-agent-findings`;
      if (await deps.bucketTaken(name)) return failed(event.RequestType === "Create" ? bucketTakenCreateRefusal(name) : bucketTakenRefusal(name));
    }
  }

  signal?.throwIfAborted();
  await deps.migrate();

  signal?.throwIfAborted();
  const copied = await deps.copyAssets(bucket);
  deps.log(`assets: ${copied.written} written, ${copied.skipped} already there`);
  return SUCCESS;
}
