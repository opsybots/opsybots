// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { DescribeStacksCommand } from "@aws-sdk/client-cloudformation";
import { GENERATED_DEFAULT_ARTIFACT_VERSION } from "@/lib/agents.generated";
import { installAccountId } from "@/lib/install/account-id";
import { logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getDb } from "@/lib/tenancy/db";
import { updateChecksOn } from "@/lib/update-check/setting";
import {
  dashboardLinkPrefilled,
  dashboardStackConsoleUrl,
  dashboardTemplateUrl,
  dashboardUpdateCli,
  ownStack,
  type OwnStack,
} from "./dashboard-stack";
import { planUpdate, type UpdatePlan } from "./plan";
import { makeReleaseCheckRepo, type ReleaseCheckRow } from "./release-check-repo";
import type { ReleaseIndex } from "./release-index";
import { liveStackSend, readDashboardStack, type DashboardStackState, type StackSend } from "./stack-status";
import { updateSteps, type DashboardStep, type UpdateSteps } from "./steps";

/**
 * EVERYTHING SETTINGS, UPDATES SHOWS, AND THE NOTICE (customer-edition check-in and updates spec 4.7,
 * "The notice" and "The page: Settings > Updates"; 4.5 for the plan). It reads the stored
 * release_check row, the install's own AWS account (process-cached), the web function's own stack
 * variables and the active connected accounts; it calls no OpsyBots service and reads no release index
 * from the network. The notice (`loadUpdateNotice`) reads the same less the AWS account, and never the
 * stack.
 *
 * The one AWS call is the dashboard stack's own status, made only when there is something to update
 * (a target) and the stack's id is known, and it is NOT awaited here: `liveDashboard` is a promise the
 * page awaits inside its own Suspense boundary, because with CloudFormation unreachable the SDK's
 * retries hold a read for about 24 seconds, and the rest of the page must never wait on it. Every
 * account step is final without it: an account's state depends on whether step 1 is done, and step 1
 * is done exactly when there is no target, whatever the stack is doing.
 *
 * Server-only and web-only: it resolves the tenant from the request, so the jobs bundle never imports it.
 */

/** The CLI's stack when the web function was given no stack id (local development, or an older template). */
export const DEFAULT_DASHBOARD_STACK = "opsybots-dashboard";

/** One active connected account, as the checklist lists it. `accountId` is the 12-digit AWS account id. */
export interface UpdateAccount {
  accountId: string;
  label: string;
  region: string;
  /** The dashboard stack's ARN when this account's agents are that stack's nested stack (they update with step 1), else null. */
  managedByStack: string | null;
}

/**
 * Whether the page could make a plan. `not-checked` is no release index stored yet; `off` is checks
 * turned off (the stack's CheckForUpdates), whatever is stored.
 */
export type UpdateCheck = "ok" | "not-checked" | "off";

export interface DashboardLinks {
  /** The dashboard stack's region (its nested stacks' too); null when unknown, and then no link is made. */
  region: string | null;
  /**
   * The dashboard's stack in the console: the update itself with the template filled in when the stack's
   * id and a target are known, the stack when only its id is, the stacks list otherwise; null when the
   * region is unknown.
   */
  consoleUrl: string | null;
  /** True when `consoleUrl` is the update with the template filled in, so the steps check the address instead of pasting it. */
  prefilled: boolean;
  /** The target's dashboard template in the stack's own bucket; null with no target or no region. */
  templateUrl: string | null;
  /** The full update-stack command for that template; null whenever `templateUrl` is. */
  cli: string | null;
  /** True when the stack loads its code from a bucket of the customer's own. */
  ownBucket: boolean;
}

/** Step 1 as the dashboard stack's own state makes it, with that state (the page tells its two failures apart). */
export interface LiveDashboard {
  stack: DashboardStackState;
  step: DashboardStep;
}

export interface UpdateView {
  /** The running version (GENERATED_DEFAULT_ARTIFACT_VERSION). */
  running: string;
  check: UpdateCheck;
  /** Null unless `check` is "ok" (and for a running version that is not a product version). */
  plan: UpdatePlan | null;
  /** The install's own AWS account, for step 1's sign-in line; null when it could not be read. */
  awsAccountId: string | null;
  /** Every step, with the dashboard stack UNREAD: step 1 here is what shows until `liveDashboard` answers. */
  steps: UpdateSteps;
  /** The dashboard step once its stack is read; null when it is not read (no target, or no stack id). */
  liveDashboard: Promise<LiveDashboard> | null;
  dashboard: DashboardLinks;
  /** When the release index was last read and accepted; null before the first, and while checks are off. */
  checkedAt: Date | null;
  /** The latest check's error (step and error name), or null after a clean one and while checks are off. */
  lastError: string | null;
}

/** What the plan is made from. */
export interface LoadUpdatePlanDeps {
  running: string;
  readRow(): Promise<ReleaseCheckRow | null>;
  /** Whether this install may download the release index (`updateChecksOn`). */
  checksOn(): boolean;
  stack(): OwnStack;
}

/** What the notice is made from: the plan's sources and the active accounts, and never a stack read. */
export interface LoadUpdateNoticeDeps extends LoadUpdatePlanDeps {
  /** The active connected accounts the viewer may see. */
  accounts(): Promise<UpdateAccount[]>;
}

export interface LoadUpdateViewDeps extends LoadUpdateNoticeDeps {
  /** The install's AWS account, or null when it cannot be read. */
  accountId(): Promise<string | null>;
  /** The dashboard stack's state; never rejects (readDashboardStack's contract). */
  readStack(stackId: string): Promise<DashboardStackState>;
}

/**
 * What the update notice offers (spec 4.7, "The notice"), or null for nothing:
 *
 * - `target`: the update, with whether it carries security fixes.
 * - `finish`: no target, but connected accounts are still behind the running version.
 */
export type UpdateNoticeVariant =
  | { kind: "target"; version: string; security: boolean }
  | { kind: "finish"; accountsLeft: number };

/** The plan, or why there is none. Pure. */
export function planFor(input: { running: string; index: ReleaseIndex | null; ownBucket: boolean }): {
  check: UpdateCheck;
  plan: UpdatePlan | null;
} {
  const { running, index, ownBucket } = input;
  if (index === null) return { check: "not-checked", plan: null };
  return { check: "ok", plan: planUpdate({ running, index, ownBucket }) };
}

function dashboardLinks(own: OwnStack, target: string | null): DashboardLinks {
  const { region, stackId, bucket, ownBucket } = own;
  if (region === null) return { region: null, consoleUrl: null, prefilled: false, templateUrl: null, cli: null, ownBucket };
  const templateUrl = target === null ? null : dashboardTemplateUrl(region, bucket, target);
  return {
    region,
    consoleUrl: dashboardStackConsoleUrl(region, stackId, templateUrl),
    prefilled: dashboardLinkPrefilled(stackId, templateUrl),
    templateUrl,
    // update-stack takes the stack id as readily as its name, and the id cannot match another stack.
    cli: templateUrl === null ? null : dashboardUpdateCli(region, stackId ?? DEFAULT_DASHBOARD_STACK, templateUrl),
    ownBucket,
  };
}

/**
 * The stored row and the plan made from it, with the stack variables read. With checks off there is no
 * plan even when an index is stored: it was downloaded before they were turned off and is never
 * refreshed, so what it offers may be long out of date.
 */
async function readPlan(deps: LoadUpdatePlanDeps) {
  const own = deps.stack();
  const row = await deps.readRow();
  if (!deps.checksOn()) return { own, row, check: "off" as const, plan: null };
  return { own, row, ...planFor({ running: deps.running, index: row?.index ?? null, ownBucket: own.ownBucket }) };
}

/**
 * The plan alone, as the page makes it: what Check again needs to report an account's step as the page
 * will show it (an account waits for step 1 while there is a target). Lists no account and reads no
 * stack.
 */
export function makeLoadUpdatePlan(
  deps: LoadUpdatePlanDeps,
): () => Promise<{ check: UpdateCheck; plan: UpdatePlan | null }> {
  return async () => {
    const { check, plan } = await readPlan(deps);
    return { check, plan };
  };
}

/**
 * The checklist's account input: stored versions are matched on the 12-digit AWS account id, and the
 * stack name comes with each account step's links on the page, so none is needed here.
 */
function stepAccounts(accounts: readonly UpdateAccount[]) {
  return accounts.map((a) => ({ id: a.accountId, accountId: a.accountId, label: a.label, region: a.region, stackName: null, managedByStack: a.managedByStack }));
}

/**
 * The update notice's variant, read now (spec 4.7, "The notice"). In order: the target, else the
 * accounts left, else nothing.
 *
 * It reads what the plan is made from (the stored row) and the active accounts, and nothing else: it
 * never reads the dashboard's stack and never downloads the index, because it runs on every page an
 * admin opens. The stack is not needed: with no target, step 1 is done whatever the stack is doing, so the accounts are compared with
 * the running version exactly as Settings, Updates compares them.
 *
 * With no plan (no index stored yet, checks turned off, or a development build) there is no target, so only accounts left
 * can show: they come from the stored
 * versions alone, and a development build's version compares with none of them.
 */
export function makeLoadUpdateNotice(deps: LoadUpdateNoticeDeps): () => Promise<UpdateNoticeVariant | null> {
  return async () => {
    const [{ row, plan }, accounts] = await Promise.all([readPlan(deps), deps.accounts()]);

    if (plan?.target) return { kind: "target", version: plan.target.version, security: plan.security };

    const { accountsLeft } = updateSteps({
      running: deps.running,
      plan,
      stack: { status: "unknown" },
      accounts: stepAccounts(accounts),
      versions: row?.accounts ?? null,
    });
    return accountsLeft > 0 ? { kind: "finish", accountsLeft } : null;
  };
}

export function makeLoadUpdateView(deps: LoadUpdateViewDeps): () => Promise<UpdateView> {
  return async () => {
    const [{ own, row, check, plan }, awsAccountId, accounts] = await Promise.all([
      readPlan(deps),
      deps.accountId(),
      deps.accounts(),
    ]);

    const input = {
      running: deps.running,
      plan,
      accounts: stepAccounts(accounts),
      versions: row?.accounts ?? null,
    };
    const target = plan?.target?.version ?? null;
    const liveDashboard =
      target !== null && own.stackId !== null
        ? deps.readStack(own.stackId).then((stack) => ({ stack, step: updateSteps({ ...input, stack }).steps[0] }))
        : null;

    return {
      running: deps.running,
      check,
      plan,
      awsAccountId,
      steps: updateSteps({ ...input, stack: { status: "unknown" } }),
      liveDashboard,
      dashboard: dashboardLinks(own, target),
      checkedAt: check === "off" ? null : (row?.indexCheckedAt ?? null),
      lastError: check === "off" ? null : (row?.lastError ?? null),
    };
  };
}

/**
 * A `StackSend` that logs a failed call as `updates_stack_read_failed`, with the command and the error
 * NAME only, and rethrows it, so `readDashboardStack` still turns the failure into `unknown` (or a
 * rolled-back update without its reason) exactly as it would unwrapped.
 */
export function withStackReadMarker(send: StackSend): StackSend {
  return async (command) => {
    try {
      return await send(command);
    } catch (err) {
      logOpsInfo(OPS_EVENTS.updatesStackReadFailed, {
        command: command instanceof DescribeStacksCommand ? "DescribeStacks" : "DescribeStackEvents",
        error: err instanceof Error ? err.name : "unknown",
      });
      throw err;
    }
  };
}

function liveDeps(): LoadUpdateViewDeps {
  return {
    running: GENERATED_DEFAULT_ARTIFACT_VERSION,
    readRow: () => makeReleaseCheckRepo(getDb()).read(),
    checksOn: () => updateChecksOn(),
    accountId: installAccountId,
    stack: () => ownStack(),
    async accounts() {
      // The no-decrypt list: the page needs no ExternalId, and one undecryptable row must not blank it.
      const { tenantId, scope } = await resolveTenant();
      const all = await getAccountsRepo().listSummariesForTenant(tenantId, scope);
      return all
        .filter((a) => a.status === "active")
        .map(({ accountId, label, region, managedByStack }) => ({ accountId, label, region, managedByStack: managedByStack ?? null }));
    },
    readStack: (stackId) => readDashboardStack(stackId, withStackReadMarker(liveStackSend())),
  };
}

/** Settings, Updates' view, read now. */
export function loadUpdateView(): Promise<UpdateView> {
  return makeLoadUpdateView(liveDeps())();
}

/** The plan Settings, Updates would show, read now, without the accounts or the stack. */
export function loadUpdatePlan(): Promise<{ check: UpdateCheck; plan: UpdatePlan | null }> {
  return makeLoadUpdatePlan(liveDeps())();
}

/** The update notice's variant, read now, for the (app) layout (components/update-notice.tsx). */
export function loadUpdateNotice(): Promise<UpdateNoticeVariant | null> {
  return makeLoadUpdateNotice(liveDeps())();
}
