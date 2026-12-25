// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ACCOUNT_MINUTES,
  ACCOUNT_NOT_UPDATED_YET,
  ACCOUNT_UPDATE_LINK,
  ACCOUNT_PAGE_LINK,
  ACCOUNT_STEPS_UNAVAILABLE,
  AFTER_STEP_1,
  CHECK_AGAIN,
  CHECK_NOW,
  CHECKING,
  CHECKS_OFF,
  CHECKS_OFF_DETAIL,
  DASHBOARD_NEEDS_CHECKS,
  RELEASES_LINK,
  STEP_NOT_CHECKED,
  TURN_ON_CHECKS,
  DASHBOARD_MINUTES,
  DASHBOARD_REGION_UNKNOWN,
  DASHBOARD_STEP_TITLE,
  EXPLAINER,
  FAILED_DASHBOARD,
  IN_PROGRESS_DASHBOARD,
  LAST_CHECK_FAILED,
  NOT_CHECKED_YET,
  OPEN_IN_AWS,
  PAGE_DESCRIPTION,
  PAGE_TITLE,
  PREFER_COMMAND_LINE,
  RECHECK_FAILED,
  ROLLBACK_FAILED_DASHBOARD,
  ROLLBACK_FAILED_LINK,
  STEP_STATE_LABEL,
  UNKNOWN_ACCOUNT,
  UPDATES_PAGE_PATH,
  accountPartOfUpdate,
  accountStepTitle,
  consoleSteps,
  failureDetail,
  lastChecked,
  mirrorNote,
  noticeFinish,
  noticeTarget,
  pageStatus,
  readableFailureReason,
  stepNumber,
} from "./copy";

/**
 * The update checklist's words (customer-edition check-in and updates spec 4.7, "The notice", "The
 * page" and "Each open step"). Every string is pinned word for word, because the words are the
 * product here: they are written for a developer with little AWS experience, who follows them one
 * click at a time. The console labels are pinned as literals on purpose, so that correcting one
 * after checking it against the live console is a deliberate change to the module AND to this file.
 */

const SOURCE = readFileSync(join(__dirname, "copy.ts"), "utf8");

const INPUT = {
  awsAccountId: "123456789012",
  version: "v0.43.0",
  templateUrl: "https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com/cloudformation/v0.43.0/opsybots-dashboard.yaml",
  prefilled: false,
};

const SIGN_IN_FOR_INPUT = {
  text: "Sign in to the AWS console for account 1234-5678-9012. Check that the account number at the top right of the console matches.",
  copy: "123456789012",
};

/** An account's step that ticks the IAM acknowledgement, on the wizard's third page. */
const CAPABILITIES_STEP =
  'On the Configure stack options page, scroll down to Capabilities and tick the box that says "I acknowledge that AWS CloudFormation might create IAM resources with custom names."';
/** The dashboard's: its stack holds this account's agents as a nested stack, so the console shows a
 *  second box (seen in the live console on 2026-12-11). */
const DASHBOARD_CAPABILITIES_STEP =
  'On the Configure stack options page, scroll down to Capabilities and tick both boxes: the one that says "I acknowledge that AWS CloudFormation might create IAM resources with custom names." and the one that says "I acknowledge that AWS CloudFormation might require the following capability: CAPABILITY_AUTO_EXPAND".';

describe("the notice", () => {
  it("offers the target, with the security sentence only when the update has security fixes", () => {
    expect(noticeTarget("v0.43.0", false)).toEqual({
      text: "OpsyBots v0.43.0 is ready to install.",
      linkLabel: "Update now",
    });
    expect(noticeTarget("v0.43.0", true)).toEqual({
      text: "OpsyBots v0.43.0 is ready to install. It includes security fixes.",
      linkLabel: "Update now",
    });
  });

  it("counts the accounts left, singular for one", () => {
    expect(noticeFinish(2)).toEqual({
      text: "Finish updating OpsyBots: 2 accounts left.",
      linkLabel: "Continue",
    });
    expect(noticeFinish(1)).toEqual({
      text: "Finish updating OpsyBots: 1 account left.",
      linkLabel: "Continue",
    });
  });
});

describe("the account page", () => {
  it("sends an account that is behind to Settings, Updates, so the steps exist in one place", () => {
    // No version: the running version would contradict the notice and Settings, Updates, which name
    // the target whenever a newer one exists.
    expect(accountPartOfUpdate()).toBe("This account is part of updating OpsyBots.");
    expect(ACCOUNT_UPDATE_LINK).toBe("Go to Settings, Updates");
  });

  it("links every notice to the one Updates page", () => {
    expect(UPDATES_PAGE_PATH).toBe("/settings/updates");
  });
});

describe("the page", () => {
  it("says where things stand: the target first, then accounts left", () => {
    const at = (over: Partial<Parameters<typeof pageStatus>[0]>) =>
      pageStatus({ running: "v0.42.0", target: null, accountsLeft: 0, ...over });
    expect(at({ target: "v0.43.0" })).toBe("You're on v0.42.0. v0.43.0 is ready.");
    // A target wins over accounts left (they wait for step 1).
    expect(at({ target: "v0.43.0", accountsLeft: 2 })).toBe("You're on v0.42.0. v0.43.0 is ready.");
    expect(at({ accountsLeft: 1 })).toBe("Finish updating OpsyBots: 1 account left.");
    expect(at({ accountsLeft: 2 })).toBe("Finish updating OpsyBots: 2 accounts left.");
    // The notice says the same words for accounts left.
    expect(at({ accountsLeft: 3 })).toBe(noticeFinish(3).text);
    // Up to date only with nothing left.
    expect(at({})).toBe("OpsyBots is up to date.");
  });

  it("explains once what updating means, word for word", () => {
    expect(EXPLAINER).toBe(
      "OpsyBots runs in your AWS accounts as CloudFormation stacks. Updating means telling each stack to use the new version. You do it in the AWS console; this page tells you what to click and ticks each step off when it's done. It takes about 15 minutes for the dashboard and about 5 for each account.",
    );
  });

  it("states how long each kind of step takes, and the explainer agrees", () => {
    expect(DASHBOARD_MINUTES).toBe(15);
    expect(ACCOUNT_MINUTES).toBe(5);
    expect(EXPLAINER).toContain(`about ${DASHBOARD_MINUTES} minutes for the dashboard`);
    expect(EXPLAINER).toContain(`about ${ACCOUNT_MINUTES} for each account`);
  });

  it("pins the step states' words", () => {
    expect(UNKNOWN_ACCOUNT).toBe("Couldn't check this account yet.");
    expect(AFTER_STEP_1).toBe("After step 1");
    expect(IN_PROGRESS_DASHBOARD).toBe(
      "AWS is updating the dashboard. This page may reload when the new version takes over.",
    );
    expect(FAILED_DASHBOARD).toBe("The last update didn't finish.");
  });
});

describe("Settings, Updates", () => {
  it("names the page as the settings hub's card does", () => {
    expect(PAGE_TITLE).toBe("Updates");
    expect(PAGE_DESCRIPTION).toBe("Keep OpsyBots up to date.");
  });

  it("says what checks being off means, and never that all is well", () => {
    expect(CHECKS_OFF).toBe("Checking for updates is off.");
    expect(CHECKS_OFF_DETAIL).toBe("While it's off, this page can't say whether there is a newer version.");
    expect(RELEASES_LINK).toEqual({ label: "See all releases", href: "https://opsybots.com/docs/releases/" });
    expect(TURN_ON_CHECKS).toBe("How to turn it on");
    expect(STEP_NOT_CHECKED).toBe("Not checked");
    expect(DASHBOARD_NEEDS_CHECKS).toBe("Turn checking on to see the steps for updating the dashboard.");
  });

  it("says when nothing has been checked yet, and how the last check went", () => {
    expect(NOT_CHECKED_YET).toBe("OpsyBots hasn't checked for updates yet.");
    expect(LAST_CHECK_FAILED).toBe(
      "The last check didn't finish. OpsyBots tries again by itself, or you can choose Check now.",
    );
    expect(LAST_CHECK_FAILED).toContain(CHECK_NOW);
    expect(CHECK_NOW).toBe("Check now");
    expect(CHECKING).toBe("Checking...");
  });

  it("says when it last checked, in words", () => {
    const at = new Date("2026-10-19T10:00:00Z");
    const after = (ms: number) => lastChecked(at, new Date(at.getTime() + ms));
    expect(after(0)).toBe("Last checked just now.");
    expect(after(59_000)).toBe("Last checked just now.");
    expect(after(60_000)).toBe("Last checked 1 minute ago.");
    expect(after(5 * 60_000)).toBe("Last checked 5 minutes ago.");
    expect(after(60 * 60_000)).toBe("Last checked 1 hour ago.");
    expect(after(2 * 60 * 60_000 + 59 * 60_000)).toBe("Last checked 2 hours ago.");
    expect(after(24 * 60 * 60_000)).toBe("Last checked 1 day ago.");
    expect(after(3 * 24 * 60 * 60_000)).toBe("Last checked 3 days ago.");
    // A clock that runs behind the stored time never reads as the future.
    expect(after(-5 * 60_000)).toBe("Last checked just now.");
  });

  it("reminds an install with its own bucket to copy the version first", () => {
    expect(mirrorNote("v0.43.0")).toBe("First copy v0.43.0 into your bucket (the install guide, Mirroring).");
  });

  it("names each step, the dashboard first, an account by its name and grouped id", () => {
    expect(stepNumber(1)).toBe("Step 1");
    expect(stepNumber(3)).toBe("Step 3");
    expect(DASHBOARD_STEP_TITLE).toBe("The dashboard (this AWS account)");
    expect(accountStepTitle("Production", "123456789012")).toBe("Production (account 1234-5678-9012)");
  });

  it("labels every step state, and a waiting account reads After step 1", () => {
    expect(STEP_STATE_LABEL).toEqual({
      done: "Done",
      todo: "To do",
      waiting: "After step 1",
      "in-progress": "Updating",
      failed: "Didn't finish",
      unknown: "Couldn't check",
    });
    expect(STEP_STATE_LABEL.waiting).toBe(AFTER_STEP_1);
  });

  it("gives AWS's reason for a failed update, and a link for one AWS could not roll back", () => {
    expect(failureDetail("The dashboard is already on v0.43.0. Nothing was changed.")).toBe(
      "AWS gave this reason: The dashboard is already on v0.43.0. Nothing was changed.",
    );
    expect(ROLLBACK_FAILED_DASHBOARD).toBe(
      "The last update didn't finish, and AWS couldn't put the dashboard back the way it was. It needs fixing in the AWS console before it can be updated again.",
    );
    expect(ROLLBACK_FAILED_LINK).toEqual({
      label: "How to fix a stuck update",
      href: "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-updating-stacks-continueupdaterollback.html",
    });
  });

  it("tells the admin to open the stack in the console when the dashboard's region is unknown", () => {
    expect(DASHBOARD_REGION_UNKNOWN).toBe("Open your dashboard's stack in the AWS CloudFormation console to update it.");
  });

  it("pins the account step's own words", () => {
    expect(ACCOUNT_PAGE_LINK).toBe("Open this account");
    expect(ACCOUNT_NOT_UPDATED_YET).toBe(
      "This account isn't on the new version yet. When AWS has finished updating it, choose Check again.",
    );
    expect(ACCOUNT_NOT_UPDATED_YET).toContain(CHECK_AGAIN);
    expect(RECHECK_FAILED).toBe("Couldn't check this account right now. Try again in a minute.");
    expect(ACCOUNT_STEPS_UNAVAILABLE).toBe("Couldn't load this account's steps right now. Try again in a minute.");
  });

  it("labels the Open in AWS button the steps name, and the command line fallback", () => {
    expect(OPEN_IN_AWS).toBe("Open in AWS");
    expect(consoleSteps("dashboard", INPUT)[1]!.text).toContain(OPEN_IN_AWS);
    expect(PREFER_COMMAND_LINE).toBe("Prefer the command line?");
  });
});

describe("consoleSteps", () => {
  it("walks the dashboard's update, one click at a time, and leaves every setting alone", () => {
    expect(consoleSteps("dashboard", INPUT)).toEqual([
      SIGN_IN_FOR_INPUT,
      { text: "Choose Open in AWS on this page. It opens your dashboard's stack in the AWS console." },
      { text: "On the stack's page, choose Update stack." },
      { text: "In the menu that opens, choose Make a direct update. The next page is where you choose the template." },
      { text: "Choose Replace existing template." },
      { text: "Choose Amazon S3 URL, then paste this address into the box below it.", copy: INPUT.templateUrl },
      { text: "Choose Next at the bottom of the page. The next page shows the stack's settings." },
      { text: "Leave every setting as it is." },
      { text: "Choose Next at the bottom of the page. The next page is called Configure stack options." },
      { text: DASHBOARD_CAPABILITIES_STEP },
      { text: "Choose Next at the bottom of the page. The next page is the review page." },
      { text: "On the review page, choose Submit at the bottom of the page." },
      { text: "This takes about 15 minutes. You can leave this page; it checks for you." },
    ]);
  });

  it("walks an account's update the same way, with the version to set and a stack to pick from a list", () => {
    expect(consoleSteps("account", INPUT)).toEqual([
      SIGN_IN_FOR_INPUT,
      { text: "Choose Open in AWS on this page. It opens the AWS console with a list of stacks." },
      { text: "In that list, choose the name of this account's stack to open it." },
      { text: "On the stack's page, choose Update stack." },
      { text: "In the menu that opens, choose Make a direct update. The next page is where you choose the template." },
      { text: "Choose Replace existing template." },
      { text: "Choose Amazon S3 URL, then paste this address into the box below it.", copy: INPUT.templateUrl },
      { text: "Choose Next at the bottom of the page. The next page shows the stack's settings." },
      {
        text: "Find ArtifactVersion and change it to v0.43.0. Leave every other setting as it is.",
        copy: "v0.43.0",
      },
      { text: "Choose Next at the bottom of the page. The next page is called Configure stack options." },
      { text: CAPABILITIES_STEP },
      { text: "Choose Next at the bottom of the page. The next page is the review page." },
      { text: "On the review page, choose Submit at the bottom of the page." },
      {
        text: "This takes about 5 minutes. You can leave this page. When it's done, come back and choose Check again to tick this step off.",
      },
    ]);
  });

  it("names the account's stack in the list step when the stack's name is known", () => {
    const steps = consoleSteps("account", { ...INPUT, stackName: "opsybots-onboarding" });
    expect(steps[2]).toEqual({ text: "In that list, choose opsybots-onboarding to open it." });
    // Only that one step differs from the unnamed walk.
    const unnamed = consoleSteps("account", INPUT);
    expect(steps.filter((s, i) => s.text !== unnamed[i]?.text)).toHaveLength(1);
    expect(steps).toHaveLength(unnamed.length);
  });

  it("ignores a missing, null or empty stack name, and a name given for the dashboard", () => {
    const unnamed = consoleSteps("account", INPUT);
    expect(consoleSteps("account", { ...INPUT, stackName: null })).toEqual(unnamed);
    expect(consoleSteps("account", { ...INPUT, stackName: "" })).toEqual(unnamed);
    expect(consoleSteps("dashboard", { ...INPUT, stackName: "opsybots-dashboard" })).toEqual(
      consoleSteps("dashboard", INPUT),
    );
  });

  it("promises an automatic check for the dashboard only, and sends an account back to Check again", () => {
    expect(CHECK_AGAIN).toBe("Check again");
    const lastText = (kind: "dashboard" | "account") => consoleSteps(kind, INPUT).at(-1)?.text ?? "";
    expect(lastText("dashboard")).toContain("it checks for you");
    expect(lastText("account")).not.toContain("it checks for you");
    expect(lastText("account")).toContain(`choose ${CHECK_AGAIN} to tick this step off`);
  });

  it("names ArtifactVersion for an account and never for the dashboard", () => {
    const text = (kind: "dashboard" | "account") =>
      consoleSteps(kind, INPUT)
        .map((s) => `${s.text} ${s.copy ?? ""}`)
        .join("\n");
    expect(text("account")).toContain("ArtifactVersion");
    expect(text("dashboard")).not.toContain("ArtifactVersion");
    // The dashboard's template carries its own version, so there is no version to copy.
    expect(consoleSteps("dashboard", INPUT).some((s) => s.copy === INPUT.version)).toBe(false);
  });

  it("starts the dashboard's walk on the update's first page when the link carries the template", () => {
    // The pre-filled link opens the wizard with Replace existing template chosen and the address in
    // the Amazon S3 URL box (checked in the live console), so the steps that reach that page go and
    // the paste becomes a check of the address.
    expect(consoleSteps("dashboard", { ...INPUT, prefilled: true })).toEqual([
      SIGN_IN_FOR_INPUT,
      {
        text: "Choose Open in AWS on this page. It opens the update of your dashboard's stack in the AWS console, with Replace existing template already chosen.",
      },
      { text: "Check that the Amazon S3 URL box holds this address.", copy: INPUT.templateUrl },
      { text: "Choose Next at the bottom of the page. The next page shows the stack's settings." },
      { text: "Leave every setting as it is." },
      { text: "Choose Next at the bottom of the page. The next page is called Configure stack options." },
      { text: DASHBOARD_CAPABILITIES_STEP },
      { text: "Choose Next at the bottom of the page. The next page is the review page." },
      { text: "On the review page, choose Submit at the bottom of the page." },
      { text: "This takes about 15 minutes. You can leave this page; it checks for you." },
    ]);
  });

  it("from the pre-filled link, never says to paste, and the walk after the template page is unchanged", () => {
    const full = consoleSteps("dashboard", INPUT);
    const prefilled = consoleSteps("dashboard", { ...INPUT, prefilled: true });
    expect(prefilled.some((s) => /paste|Update stack|Make a direct update/.test(s.text))).toBe(false);
    const afterTemplate = (steps: typeof full) => steps.slice(steps.findIndex((s) => s.copy === INPUT.templateUrl) + 1);
    expect(afterTemplate(prefilled)).toEqual(afterTemplate(full));
  });

  it("ignores prefilled for an account, whose link lands on a list of stacks", () => {
    expect(consoleSteps("account", { ...INPUT, prefilled: true })).toEqual(consoleSteps("account", INPUT));
  });

  it("groups the account id for reading and offers the twelve digits to copy", () => {
    const [first] = consoleSteps("dashboard", { ...INPUT, awsAccountId: "987654321098" });
    expect(first).toEqual({
      text: "Sign in to the AWS console for account 9876-5432-1098. Check that the account number at the top right of the console matches.",
      copy: "987654321098",
    });
  });

  it("leaves an id that is not twelve digits as it is", () => {
    const [first] = consoleSteps("account", { ...INPUT, awsAccountId: "12345" });
    expect(first?.text).toContain("account 12345.");
    expect(first?.copy).toBe("12345");
  });

  it("quotes the acknowledgement CloudFormation shows, once", () => {
    const quote = "I acknowledge that AWS CloudFormation might create IAM resources with custom names.";
    for (const kind of ["dashboard", "account"] as const) {
      const hits = consoleSteps(kind, INPUT).filter((s) => s.text.includes(`"${quote}"`));
      expect(hits).toHaveLength(1);
      expect(hits[0]?.text).toContain("scroll down to Capabilities");
    }
  });

  it("asks for the AUTO_EXPAND box on the dashboard's stack only", () => {
    const quote = "I acknowledge that AWS CloudFormation might require the following capability: CAPABILITY_AUTO_EXPAND";
    expect(consoleSteps("dashboard", INPUT).filter((s) => s.text.includes(`"${quote}"`))).toHaveLength(1);
    expect(consoleSteps("account", INPUT).some((s) => s.text.includes("AUTO_EXPAND"))).toBe(false);
  });

  it("orders the labels the way the console shows them", () => {
    const labels = [
      "Open in AWS",
      "Update",
      "Make a direct update",
      "Replace existing template",
      "Amazon S3 URL",
      "Next",
      "Configure stack options",
      "Capabilities",
      "Submit",
    ];
    for (const kind of ["dashboard", "account"] as const) {
      const texts = consoleSteps(kind, INPUT).map((s) => s.text);
      let from = 0;
      for (const label of labels) {
        const at = texts.findIndex((t, i) => i >= from && t.includes(label));
        expect(at, `${kind}: ${label}`).toBeGreaterThanOrEqual(from);
        from = at + (label === "Next" ? 0 : 1);
      }
    }
  });
});

describe("readableFailureReason", () => {
  const WRAPPED =
    "Received response status [FAILED] from custom resource. Message returned: This update would move the dashboard from v0.42.0 to v0.44.0, which skips v0.43. Nothing was changed. (RequestId: 4f2c1b3e-5d6a-4c7b-8e9f-0a1b2c3d4e5f)";
  const MESSAGE =
    "This update would move the dashboard from v0.42.0 to v0.44.0, which skips v0.43. Nothing was changed.";

  it("returns just the message from CloudFormation's wrapper around a custom resource failure", () => {
    expect(readableFailureReason(WRAPPED)).toBe(MESSAGE);
  });

  it("tolerates a trailing period, another request id and no request id", () => {
    expect(readableFailureReason(`${WRAPPED}.`)).toBe(MESSAGE);
    expect(readableFailureReason(WRAPPED.replace("4f2c1b3e-5d6a-4c7b-8e9f-0a1b2c3d4e5f", "abc"))).toBe(MESSAGE);
    expect(readableFailureReason(WRAPPED.replace(/ \(RequestId:[^)]*\)/, ""))).toBe(MESSAGE);
  });

  it("keeps a message that has no period of its own whole", () => {
    expect(
      readableFailureReason(
        "Received response status [FAILED] from custom resource. Message returned: The package is broken (RequestId: x1)",
      ),
    ).toBe("The package is broken");
  });

  it("returns a reason that is not wrapped unchanged", () => {
    expect(readableFailureReason("The following resource(s) failed to update: [WebFunction].")).toBe(
      "The following resource(s) failed to update: [WebFunction].",
    );
    expect(readableFailureReason("Resource update cancelled")).toBe("Resource update cancelled");
  });

  it("leaves a wrapper with an empty message as it is", () => {
    const empty = "Received response status [FAILED] from custom resource. Message returned:  (RequestId: x)";
    expect(readableFailureReason(empty)).toBe(empty);
  });

  it("keeps null as null", () => {
    expect(readableFailureReason(null)).toBeNull();
  });
});

describe("the module's source", () => {
  it("has no em dash", () => {
    // Built from the code point, so this file carries no em dash itself.
    expect(SOURCE).not.toContain(String.fromCodePoint(0x2014));
  });

  it("is plain ASCII, so a label copied from the console never carries a look-alike character", () => {
    // eslint-disable-next-line no-control-regex
    expect(SOURCE).toMatch(/^[\x00-\x7f]*$/);
  });

  it("names no plan task, review term or document path in text that ships", () => {
    expect(SOURCE).not.toMatch(/\bTask \d+/);
    expect(SOURCE).not.toMatch(/\bR\d{2}\b/);
    expect(SOURCE).not.toMatch(/\bdocs\//);
  });

  it("is pure: no server-only, no AWS and no next/*", () => {
    expect(SOURCE).not.toMatch(/from\s+["'](server-only|next\/|@aws-sdk\/)/);
  });

  it("records the date the console labels were last checked against the live console", () => {
    expect(SOURCE).toMatch(/Console labels last checked: \d{4}-\d{2}-\d{2}, against the live CloudFormation console/);
    expect(SOURCE).not.toContain("not yet checked against the live console");
  });
});
