// SPDX-License-Identifier: Apache-2.0
import { compareRelease, parseRelease, type Release } from "@/lib/install/versions";
import type { StoredAccountVersion } from "./account-versions";
import type { UpdatePlan } from "./plan";
import type { DashboardStackState } from "./stack-status";

/**
 * THE UPDATE CHECKLIST'S STEPS (customer-edition check-in and updates spec 4.7, "The page" and
 * "Progress and failures"; 4.4, "Why the account versions are stored").
 *
 * Step 1 is the dashboard's own stack; every step after it is one connected account, in the order the
 * caller lists them. A pure function over the running version, the plan, the dashboard stack's state
 * and the stored account versions, so the notice, Settings > Updates and the jobs pass count the same
 * way. It reads nothing and calls nothing: the stored versions are compared with the running version
 * HERE, at render time, which is why they never need rewriting when the dashboard updates (an entry
 * read by an older dashboard simply reads behind once `running` moves on).
 *
 * Pure: no `server-only`, no AWS, no `next/*`. The jobs bundle and pages both import it (the stack
 * state is a type only, erased at build).
 */

export type StepState = "done" | "todo" | "waiting" | "in-progress" | "failed" | "unknown";

export interface DashboardStep {
  kind: "dashboard";
  state: StepState;
  /** The version the dashboard is being updated to, or null when there is nothing to update to. */
  target: string | null;
  /** Why the last update failed: only on a rolled-back update that had a reason to give. */
  failure: string | null;
  /** The nested stack that failed, when a rolled-back update failed inside it (its events are the reason). */
  nestedStackId: string | null;
  /**
   * True when the dashboard's own account is connected and its agents are a nested stack of this one:
   * they update with step 1, so that account is no step of its own. A parent update completes only
   * after its nested stack does, so step 1 needs no extra done condition for them.
   */
  includesAgents: boolean;
}

export interface AccountStep {
  kind: "account";
  /** The account's 12-digit AWS account id, which is also what the stored versions are keyed on. */
  connectedAccountId: string;
  awsAccountId: string;
  label: string;
  region: string;
  stackName: string | null;
  state: StepState;
  /** The lowest agent version deployed there, as stored, or null when it has none or it is unknown. */
  from: string | null;
}

export interface UpdateStepsInput {
  /** The running version (GENERATED_DEFAULT_ARTIFACT_VERSION). */
  running: string;
  /** Null when there is no plan (no index yet, a development build, or an unreadable account id). */
  plan: UpdatePlan | null;
  stack: DashboardStackState;
  /** `accountId` is the 12-digit AWS account id and is what a stored entry is matched on; `id` is not read. */
  accounts: readonly {
    id: string;
    accountId: string;
    label: string;
    region: string;
    stackName: string | null;
    /** The dashboard stack's ARN when this account's agents are that stack's nested stack, else null. */
    managedByStack: string | null;
  }[];
  /** Null when no account has been read yet. */
  versions: readonly StoredAccountVersion[] | null;
}

export interface UpdateSteps {
  steps: [DashboardStep, ...AccountStep[]];
  /**
   * Accounts still to update: `todo` or `waiting`. An account that could not be read is not counted,
   * and neither is a stack-managed one (it is part of step 1).
   */
  accountsLeft: number;
  /** True while the dashboard step is not done or an account is still to update. */
  active: boolean;
}

function dashboardStep(plan: UpdatePlan | null, stack: DashboardStackState): DashboardStep {
  const target = plan?.target?.version ?? null;
  // Nothing to update to: the dashboard is current whatever its stack is doing.
  if (target === null) return { kind: "dashboard", state: "done", target: null, failure: null, nestedStackId: null, includesAgents: false };
  switch (stack.status) {
    case "in-progress":
      return { kind: "dashboard", state: "in-progress", target, failure: null, nestedStackId: null, includesAgents: false };
    case "rolled-back":
      return { kind: "dashboard", state: "failed", target, failure: stack.reason, nestedStackId: stack.nestedStackId, includesAgents: false };
    case "rollback-failed":
      return { kind: "dashboard", state: "failed", target, failure: null, nestedStackId: null, includesAgents: false };
    // A stack that is stable, or could not be read, is "to do", never "done": the step keeps its
    // console steps, and the page keeps re-reading itself while it is to do.
    default:
      return { kind: "dashboard", state: "todo", target, failure: null, nestedStackId: null, includesAgents: false };
  }
}

/**
 * One account's state. `stored` is undefined when the account has no entry (newly connected, or not
 * read yet), which reads `unknown`: "couldn't check", counted in neither `accountsLeft` nor done.
 *
 * While the dashboard step is not done, every account with a KNOWN agent version reads `waiting`,
 * whatever that version is (spec 4.7: "While step 1 is not done they read 'After step 1'"). The agents
 * can only move to the dashboard's own version, so an account at the current version is not finished:
 * it is behind the version the dashboard is about to become. Reading it `done` would tick it and then
 * un-tick it the moment step 1 finished. Only an account with no agent stack (`none`, nothing to
 * update) and one that cannot be read (`unknown`) are unaffected.
 */
function accountState(
  stored: StoredAccountVersion | undefined,
  running: Release | null,
  dashboardDone: boolean,
): { state: StepState; from: string | null } {
  if (stored === undefined || stored.lowest === "unknown") return { state: "unknown", from: null };
  // The account has no agent stack, so there is nothing to update there.
  if (stored.lowest === "none") return { state: "done", from: null };

  // A version that does not parse, or (once the dashboard is done) a running version that does not (a
  // development build), cannot be compared, and an unreadable comparison must never pass for "current".
  const lowest = parseRelease(stored.lowest);
  if (lowest === null) return { state: "unknown", from: null };

  if (!dashboardDone) return { state: "waiting", from: stored.lowest };
  if (running === null) return { state: "unknown", from: null };
  // Step 1 is done, so the running version is the version every agent can now move to.
  return { state: compareRelease(lowest, running) >= 0 ? "done" : "todo", from: stored.lowest };
}

export function updateSteps(input: UpdateStepsInput): UpdateSteps {
  // A stack-managed account is part of step 1: its agents update when the dashboard stack does.
  const managed = input.accounts.some((a) => a.managedByStack !== null);
  const dashboard: DashboardStep = { ...dashboardStep(input.plan, input.stack), includesAgents: managed };
  const dashboardDone = dashboard.state === "done";
  const running = parseRelease(input.running);

  // Stored entries are keyed on the AWS account id. An entry for an account no longer connected is
  // never looked up, so it is ignored.
  const byAccount = new Map<string, StoredAccountVersion>();
  for (const entry of input.versions ?? []) byAccount.set(entry.awsAccountId, entry);

  const accounts: AccountStep[] = input.accounts
    .filter((account) => account.managedByStack === null)
    .map((account) => ({
    kind: "account",
    connectedAccountId: account.accountId,
    awsAccountId: account.accountId,
    label: account.label,
    region: account.region,
    stackName: account.stackName,
    ...accountState(byAccount.get(account.accountId), running, dashboardDone),
  }));

  const accountsLeft = accounts.filter((a) => a.state === "todo" || a.state === "waiting").length;
  return {
    steps: [dashboard, ...accounts],
    accountsLeft,
    active: !dashboardDone || accountsLeft > 0,
  };
}
