// SPDX-License-Identifier: Apache-2.0

/**
 * THE UPDATE CHECKLIST'S WORDS (customer-edition check-in and updates spec 4.7: "The notice", "The
 * page" and "Each open step"; section 3's anti-goal "a step that uses AWS words without saying where
 * to click").
 *
 * Every sentence the notice and Settings > Updates show lives here, so each one is pinned word for word
 * by copy.test.ts. The reader is a developer with little AWS experience, or a junior DevOps person:
 * plain words, one click per step, and no AWS word that is not followed by where it is.
 *
 * Console labels last checked: 2026-10-20, against the live CloudFormation console (us-east-1), by
 * walking a dashboard stack's update to its review page without submitting. The stack page's button
 * read Update stack (a menu: Create a change set, Make a direct update), the wizard's four pages read
 * Update stack, Specify stack details, Configure stack options and Review <stack name>, and the update
 * link that names the stack and the template (`dashboardStackConsoleUrl`) opened the first page with
 * Replace existing template chosen and the address filled in. The constants below are the words the
 * CloudFormation console itself shows; the console changes them from time to time, so each is a named
 * constant and a label found to be wrong is corrected in ONE place (and in copy.test.ts, which pins the
 * literal on purpose). Record the date of each check on the "Console labels last checked" line.
 *
 * Pure: no `server-only`, no AWS, no `next/*`. The notice (every page), Settings > Updates and the jobs
 * bundle may all import it.
 */

import { RELEASES_URL } from "@/lib/support/links";
import type { StepState } from "./steps";

// --- The console's labels (one constant each) --------------------------------------------------

/** Our own button on the Settings > Updates page; not a console label. The button takes its label from here. */
export const OPEN_IN_AWS = "Open in AWS";
/** The stack page's button that starts an update (a menu that holds Make a direct update). */
export const UPDATE_STACK = "Update stack";
/** The update method that changes the stack at once, without a change set. */
export const MAKE_A_DIRECT_UPDATE = "Make a direct update";
/** The template choice that lets the stack take a new template. */
const REPLACE_EXISTING_TEMPLATE = "Replace existing template";
/** The template source that takes an address, and the box that holds it. */
const AMAZON_S3_URL = "Amazon S3 URL";
/** The wizard's forward button. */
export const NEXT = "Next";
/** The wizard's last button. */
export const SUBMIT = "Submit";
/** The wizard's third page, which holds the capabilities box. */
const CONFIGURE_STACK_OPTIONS = "Configure stack options";
/** The section of that page that holds the box. */
export const CAPABILITIES = "Capabilities";
/** The template choice that keeps the stack's template while its parameters change. */
export const USE_EXISTING_TEMPLATE = "Use existing template";
/** The checkbox CloudFormation asks for when a template names IAM roles. */
const IAM_ACKNOWLEDGEMENT = "I acknowledge that AWS CloudFormation might create IAM resources with custom names.";
/** The second checkbox the console shows on the dashboard's stack, which holds a nested stack (this
 *  account's agents). The agents' own stack holds none, so an account step never names it. */
const AUTO_EXPAND_ACKNOWLEDGEMENT =
  "I acknowledge that AWS CloudFormation might require the following capability: CAPABILITY_AUTO_EXPAND";
/** The agents template's parameter that sets the code version (an account step edits it). */
const VERSION_PARAMETER = "ArtifactVersion";

// --- How long a step takes ---------------------------------------------------------------------

export const DASHBOARD_MINUTES = 15;
export const ACCOUNT_MINUTES = 5;

/**
 * The label of the button on an account's step that reads the account again. An account's versions are
 * re-read only by that button and by the daily job, so the page's account steps send the reader back to
 * it; the page's button takes its label from here so the two cannot disagree.
 */
export const CHECK_AGAIN = "Check again";

// --- The notice --------------------------------------------------------------------------------

/** One line of the notice and the label of its link. */
export interface Notice {
  text: string;
  linkLabel: string;
}

/** The update the notice offers. */
export function noticeTarget(version: string, security: boolean): Notice {
  return {
    text: `OpsyBots ${version} is ready to install.${security ? " It includes security fixes." : ""}`,
    linkLabel: "Update now",
  };
}

/** The dashboard is current but connected accounts are behind. */
export function noticeFinish(left: number): Notice {
  return {
    text: `Finish updating OpsyBots: ${left} ${left === 1 ? "account" : "accounts"} left.`,
    linkLabel: "Continue",
  };
}

/** Where every link about the update goes: the notice's, and the account page's line below. */
export const UPDATES_PAGE_PATH = "/settings/updates";

// --- The account page --------------------------------------------------------------------------

/**
 * On an account's own page while an agent there is known to be behind the dashboard's version: the
 * account is one step of the update, and its steps live on Settings > Updates, so they exist in one
 * place. It names no version: the dashboard's running version would contradict the notice and
 * Settings > Updates, which name the target whenever a newer one exists. The link after it takes its
 * label from ACCOUNT_UPDATE_LINK.
 */
export function accountPartOfUpdate(): string {
  return "This account is part of updating OpsyBots.";
}
export const ACCOUNT_UPDATE_LINK = "Go to Settings, Updates";

// --- The page ----------------------------------------------------------------------------------

/**
 * One sentence on where things stand, never "up to date" while anything is left: a target first; with
 * none, the accounts still to update (the notice's own words); and only with nothing left, "up to
 * date".
 */
export function pageStatus(input: { running: string; target: string | null; accountsLeft: number }): string {
  const { running, target, accountsLeft } = input;
  if (target !== null) return `You're on ${running}. ${target} is ready.`;
  if (accountsLeft > 0) return noticeFinish(accountsLeft).text;
  return "OpsyBots is up to date.";
}

/** Said once, near the top of the page. */
export const EXPLAINER =
  "OpsyBots runs in your AWS accounts as CloudFormation stacks. " +
  "Updating means telling each stack to use the new version. " +
  "You do it in the AWS console; this page tells you what to click and ticks each step off when it's done. " +
  `It takes about ${DASHBOARD_MINUTES} minutes for the dashboard and about ${ACCOUNT_MINUTES} for each account.`;

export const UNKNOWN_ACCOUNT = "Couldn't check this account yet.";
export const AFTER_STEP_1 = "After step 1";
export const IN_PROGRESS_DASHBOARD =
  "AWS is updating the dashboard. This page may reload when the new version takes over.";
export const FAILED_DASHBOARD = "The last update didn't finish.";

// --- Settings, Updates: the page's own words ---------------------------------------------------

/** The page's heading and the line under it; the settings hub's card says the same. */
export const PAGE_TITLE = "Updates";
export const PAGE_DESCRIPTION = "Keep OpsyBots up to date.";

/** No release index has been stored yet (a new install before its first check). */
export const NOT_CHECKED_YET = "OpsyBots hasn't checked for updates yet.";

/** Checks are turned off (the stack's CheckForUpdates): the page's status, and Check now's refusal. */
export const CHECKS_OFF = "Checking for updates is off.";
/** Under it: what the reader can't learn here, and where to look instead. */
export const CHECKS_OFF_DETAIL = "While it's off, this page can't say whether there is a newer version.";
export const RELEASES_LINK = { label: "See all releases", href: RELEASES_URL } as const;
/** Opens the steps that turn checks back on. */
export const TURN_ON_CHECKS = "How to turn it on";
/** Step 1's label while checks are off. "Couldn't check" would say one was tried. */
export const STEP_NOT_CHECKED = "Not checked";
/** Under step 1 while checks are off: with no version to update to, there are no steps to show. */
export const DASHBOARD_NEEDS_CHECKS = "Turn checking on to see the steps for updating the dashboard.";

/** The button that runs the check once, and its label while it runs. */
export const CHECK_NOW = "Check now";
export const CHECKING = "Checking...";

const MINUTE_MS = 60_000;

/** "N unit(s)", singular for one. */
const count = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;

/** When the release index was last read, in words. A time ahead of `now` (a clock behind) reads "just now". */
export function lastChecked(at: Date, now: Date): string {
  const minutes = Math.floor((now.getTime() - at.getTime()) / MINUTE_MS);
  if (minutes < 1) return "Last checked just now.";
  if (minutes < 60) return `Last checked ${count(minutes, "minute")} ago.`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `Last checked ${count(hours, "hour")} ago.`;
  return `Last checked ${count(Math.floor(hours / 24), "day")} ago.`;
}

/**
 * The latest check stored an error. No retry time is promised: an unreachable service or index is tried
 * again within the hour, but an index that arrived and was not accepted waits for the next day's check.
 */
export const LAST_CHECK_FAILED = `The last check didn't finish. OpsyBots tries again by itself, or you can choose ${CHECK_NOW}.`;

/** An install that loads its code from a bucket of its own must copy the release there first. */
export function mirrorNote(version: string): string {
  return `First copy ${version} into your bucket (the install guide, Mirroring).`;
}

/** A step's number, and the two kinds of title: the dashboard's own stack, and an account by name and id. */
export function stepNumber(n: number): string {
  return `Step ${n}`;
}
export const DASHBOARD_STEP_TITLE = "The dashboard (this AWS account)";
/** Step 1's title when the dashboard's own account is connected: its agents update with the stack. */
export const DASHBOARD_WITH_AGENTS_STEP_TITLE = "The dashboard and this account's agents";
export function accountStepTitle(label: string, awsAccountId: string): string {
  return `${label} (account ${groupedAccountId(awsAccountId)})`;
}

/** The label beside each step, one per state the checklist can give it. */
export const STEP_STATE_LABEL = {
  done: "Done",
  todo: "To do",
  waiting: AFTER_STEP_1,
  "in-progress": "Updating",
  failed: "Didn't finish",
  unknown: "Couldn't check",
} as const satisfies Record<StepState, string>;

/** The reason AWS gave for a failed update, already through `readableFailureReason`. */
export function failureDetail(reason: string): string {
  return `AWS gave this reason: ${reason}`;
}

/** An update AWS could not roll back: the stack is stuck until it is continued in the console. */
export const ROLLBACK_FAILED_DASHBOARD =
  "The last update didn't finish, and AWS couldn't put the dashboard back the way it was. It needs fixing in the AWS console before it can be updated again.";
export const ROLLBACK_FAILED_LINK = {
  label: "How to fix a stuck update",
  href: "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-updating-stacks-continueupdaterollback.html",
} as const;

/** The dashboard's region is unknown (a local run), so there is no link, template or command to give. */
export const DASHBOARD_REGION_UNKNOWN = "Open your dashboard's stack in the AWS CloudFormation console to update it.";

/** The link from an account step to the account's own page. */
export const ACCOUNT_PAGE_LINK = "Open this account";
/** Check again read the account and it is still behind the dashboard's version. */
export const ACCOUNT_NOT_UPDATED_YET = `This account isn't on the new version yet. When AWS has finished updating it, choose ${CHECK_AGAIN}.`;
/** Check again could not read or store the account (the database, or the account is gone). */
export const RECHECK_FAILED = "Couldn't check this account right now. Try again in a minute.";
/** Check again on the dashboard's own account: its agents are part of step 1, so only a crafted call gets here. */
export const MANAGED_ACCOUNT_RECHECK = "This account's agents update with the dashboard, in step 1.";
/** The link to the nested agents stack's events, when step 1 failed inside it. */
export const AGENTS_STACK_EVENTS_LINK = "See what failed in this account's agents";
/** An account step whose links could not be made (its record could not be read). */
export const ACCOUNT_STEPS_UNAVAILABLE = "Couldn't load this account's steps right now. Try again in a minute.";

/** The collapsed command-line fallback under each open step. */
export const PREFER_COMMAND_LINE = "Prefer the command line?";

// --- A failure reason --------------------------------------------------------------------------

/**
 * CloudFormation wraps a custom resource's refusal as "Received response status [FAILED] from custom
 * resource. Message returned: <message> (RequestId: <id>)", and the message is the only part a reader
 * needs (it is the sentence our install function wrote, ending "Nothing was changed."). Returns that
 * message when the reason has the wrapper's shape, tolerating a trailing period, any request id and a
 * missing request id; any other reason is returned as it is, and null stays null.
 */
const WRAPPED_FAILURE =
  /^Received response status \[FAILED\] from custom resource\.\s*Message returned:\s*([\s\S]*?)(?:\s*\(RequestId:[^)]*\)\.?)?\s*$/;

export function readableFailureReason(reason: string | null): string | null {
  if (reason === null) return null;
  const message = WRAPPED_FAILURE.exec(reason)?.[1]?.trim();
  return message ? message : reason;
}

// --- The console steps -------------------------------------------------------------------------

/** One step of the checklist: what to do, and a value the reader can copy to do it. */
export interface ConsoleStep {
  text: string;
  copy?: string;
}

export interface ConsoleStepsInput {
  /** The 12-digit AWS account id the stack lives in. */
  awsAccountId: string;
  /** The version being installed, such as "v0.43.0". */
  version: string;
  /** The address of the template for that version. */
  templateUrl: string;
  /**
   * True when the Open in AWS link opens the update itself, with the template already filled in
   * (`DashboardLinks.prefilled`): the reader lands on the wizard's first page, so the steps that reach
   * it go, and the paste becomes a check of the address. Ignored for an account, whose link lands on a
   * list of stacks (the dashboard stores that stack's name, not its id).
   */
  prefilled: boolean;
  /**
   * An account's stack name, when it is known: the step that picks the stack from the console's list
   * then names it. Null, empty or absent gives the step that describes it instead. Ignored for the dashboard.
   */
  stackName?: string | null;
}

/** An account id as the console writes it, 1234-5678-9012; one that is not twelve digits is left as it is. */
const groupedAccountId = (id: string) => id.replace(/^(\d{4})(\d{4})(\d{4})$/, "$1-$2-$3");

/**
 * The steps to update one stack in the AWS console, in the order the console shows them: choose the
 * stack, then the four pages of the update wizard (the template, the stack's settings, Configure stack
 * options, and the review page). Each step that lands on a new page says which, in plain words, so a
 * beginner always knows where they are.
 *
 * The two kinds differ in three places, because the two templates carry their version differently:
 * the dashboard's Open in AWS link lands on its stack (or, `prefilled`, on the update's first page with
 * the template filled in, so the steps that reach that page go and the paste becomes a check of the
 * address) and its template carries its own version, so its settings are left alone; an account's
 * link lands on a list of stacks (the dashboard stores that
 * stack's name, not its id), and its template takes the code version from the ArtifactVersion parameter,
 * which the console keeps at its previous value unless it is changed, so the account's step says to
 * change it and offers the value to copy. An account's last line sends the reader back to Check again,
 * because only that button and the daily job re-read an account; the page re-reads the dashboard's step
 * on its own until it is done (when the admin comes back to the tab, and on a timer).
 */
export function consoleSteps(kind: "dashboard" | "account", input: ConsoleStepsInput): ConsoleStep[] {
  const { awsAccountId, version, templateUrl, stackName } = input;
  const prefilled = kind === "dashboard" && input.prefilled;
  const atBottom = "at the bottom of the page";
  const next = (landing: string): ConsoleStep => ({ text: `Choose ${NEXT} ${atBottom}. ${landing}` });

  const steps: ConsoleStep[] = [
    {
      text: `Sign in to the AWS console for account ${groupedAccountId(awsAccountId)}. Check that the account number at the top right of the console matches.`,
      copy: awsAccountId,
    },
    prefilled
      ? {
          text: `Choose ${OPEN_IN_AWS} on this page. It opens the update of your dashboard's stack in the AWS console, with ${REPLACE_EXISTING_TEMPLATE} already chosen.`,
        }
      : kind === "dashboard"
        ? { text: `Choose ${OPEN_IN_AWS} on this page. It opens your dashboard's stack in the AWS console.` }
        : { text: `Choose ${OPEN_IN_AWS} on this page. It opens the AWS console with a list of stacks.` },
  ];
  if (kind === "account") {
    steps.push({
      text: stackName
        ? `In that list, choose ${stackName} to open it.`
        : "In that list, choose the name of this account's stack to open it.",
    });
  }

  if (prefilled) {
    steps.push({ text: `Check that the ${AMAZON_S3_URL} box holds this address.`, copy: templateUrl });
  } else {
    steps.push(
      { text: `On the stack's page, choose ${UPDATE_STACK}.` },
      { text: `In the menu that opens, choose ${MAKE_A_DIRECT_UPDATE}. The next page is where you choose the template.` },
      { text: `Choose ${REPLACE_EXISTING_TEMPLATE}.` },
      { text: `Choose ${AMAZON_S3_URL}, then paste this address into the box below it.`, copy: templateUrl },
    );
  }
  steps.push(
    next("The next page shows the stack's settings."),
    kind === "dashboard"
      ? { text: "Leave every setting as it is." }
      : {
          text: `Find ${VERSION_PARAMETER} and change it to ${version}. Leave every other setting as it is.`,
          copy: version,
        },
    next(`The next page is called ${CONFIGURE_STACK_OPTIONS}.`),
    kind === "dashboard"
      ? {
          text: `On the ${CONFIGURE_STACK_OPTIONS} page, scroll down to ${CAPABILITIES} and tick both boxes: the one that says "${IAM_ACKNOWLEDGEMENT}" and the one that says "${AUTO_EXPAND_ACKNOWLEDGEMENT}".`,
        }
      : {
          text: `On the ${CONFIGURE_STACK_OPTIONS} page, scroll down to ${CAPABILITIES} and tick the box that says "${IAM_ACKNOWLEDGEMENT}"`,
        },
    next("The next page is the review page."),
    { text: `On the review page, choose ${SUBMIT} ${atBottom}.` },
    kind === "dashboard"
      ? { text: `This takes about ${DASHBOARD_MINUTES} minutes. You can leave this page; it checks for you.` }
      : {
          text: `This takes about ${ACCOUNT_MINUTES} minutes. You can leave this page. When it's done, come back and choose ${CHECK_AGAIN} to tick this step off.`,
        },
  );
  return steps;
}
