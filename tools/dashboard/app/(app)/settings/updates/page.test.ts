// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { Suspense, isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToReadableStream, renderToStaticMarkup } from "react-dom/server";
import {
  ACCOUNT_PAGE_LINK,
  AFTER_STEP_1,
  CHECK_AGAIN,
  CHECK_NOW,
  CHECKS_OFF,
  CHECKS_OFF_DETAIL,
  RELEASES_LINK,
  TURN_ON_CHECKS,
  UPDATE_STACK,
  AGENTS_STACK_EVENTS_LINK,
  DASHBOARD_NEEDS_CHECKS,
  DASHBOARD_REGION_UNKNOWN,
  DASHBOARD_WITH_AGENTS_STEP_TITLE,
  EXPLAINER,
  FAILED_DASHBOARD,
  IN_PROGRESS_DASHBOARD,
  LAST_CHECK_FAILED,
  NOT_CHECKED_YET,
  OPEN_IN_AWS,
  ROLLBACK_FAILED_DASHBOARD,
  ROLLBACK_FAILED_LINK,
  UNKNOWN_ACCOUNT,
  consoleSteps,
  failureDetail,
  mirrorNote,
} from "@/lib/updates/copy";
import type { LiveDashboard, UpdateView } from "@/lib/updates/load";
import type { UpdatePlan } from "@/lib/updates/plan";
import type { DashboardStackState } from "@/lib/updates/stack-status";
import { updateSteps } from "@/lib/updates/steps";

/**
 * Settings, Updates (customer-edition check-in and updates spec 4.7, "The page: Settings > Updates" and
 * "Progress and failures"): the page for an admin in each state the checklist can be in, rendered
 * from a view the loader would hand it. The loader itself (what is read, when the stack is read) is
 * lib/updates/load.test.ts's; here the view is given, so each test names exactly what is on screen.
 */

const h = vi.hoisted(() => ({
  role: "admin" as "admin" | "editor" | "viewer",
  loadUpdateView: vi.fn(),
  startUpgrade: vi.fn(),
  notFound: vi.fn(() => {
    throw new Error("NEXT_NOT_FOUND");
  }),
}));
const RANK = { viewer: 0, editor: 1, admin: 2 } as const;
vi.mock("@/lib/auth/rbac", () => ({
  CAPABILITIES: { read: "viewer", suppress: "editor", administer: "admin" },
  hasRole: async (min: keyof typeof RANK) => RANK[h.role] >= RANK[min],
}));
vi.mock("next/navigation", () => ({
  notFound: h.notFound,
  unstable_rethrow: () => {},
  useRouter: () => ({ refresh: () => {}, push: () => {} }),
}));
vi.mock("@/lib/updates/load", () => ({ loadUpdateView: h.loadUpdateView }));
vi.mock("@/app/(app)/accounts/actions", () => ({ startUpgrade: h.startUpgrade }));
vi.mock("./actions", () => ({ checkNowAction: vi.fn(), recheckAccountAction: vi.fn() }));
// The refresher renders nothing on its own; this stand-in shows where it is mounted and how often it fires.
vi.mock("@/components/updates/auto-refresh", () => ({
  AutoRefresh: ({ everyMs }: { everyMs: number }) => `AUTO-REFRESH-EVERY-${everyMs}`,
}));
// So is the re-read on return: this stand-in shows where it is mounted and its interval, if any.
vi.mock("@/components/updates/refresh-on-return", () => ({
  RefreshOnReturn: ({ everyMs }: { everyMs: number | null }) => `REFRESH-ON-RETURN-${everyMs ?? "NO-INTERVAL"}`,
}));

import UpdatesPage from "./page";
import { LiveDashboardStep, UpdateChecklist } from "@/components/updates/update-checklist";

const RUNNING = "v0.42.0";
const INSTALL = "123456789012";
const NOW = Date.now();
const DASHBOARD = {
  region: "us-east-1",
  consoleUrl: "https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/stackinfo?stackId=x",
  prefilled: false,
  templateUrl: "https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com/cloudformation/v0.43.0/opsybots-dashboard.yaml",
  cli: "aws cloudformation update-stack --stack-name x",
  ownBucket: false,
};
const PROD: { accountId: string; label: string; region: string; managedByStack?: string | null } = {
  accountId: "210987654321",
  label: "Production",
  region: "eu-west-1",
};

const NO_PLAN: UpdatePlan = { target: null, security: false };
const TARGET = { version: "v0.43.0", line: "0.43", kind: "feature" } as const;

interface ViewInput {
  plan?: UpdatePlan | null;
  accounts?: (typeof PROD)[];
  versions?: { awsAccountId: string; lowest: string }[] | null;
  /** The dashboard stack's live state; omitted means the stack is not read (no stack id). */
  live?: DashboardStackState | "pending";
  over?: Partial<UpdateView>;
}

/** A view as loadUpdateView builds it: the steps come from the real updateSteps. */
function makeView({ plan = NO_PLAN, accounts = [], versions = null, live, over = {} }: ViewInput = {}): UpdateView {
  const input = {
    running: RUNNING,
    plan,
    accounts: accounts.map((a) => ({ id: a.accountId, managedByStack: null, ...a, stackName: null })),
    versions: versions?.map((v) => ({ connectedAccountId: v.awsAccountId, readAt: "2026-10-19T00:00:00.000Z", ...v })) ?? null,
  };
  let liveDashboard: Promise<LiveDashboard> | null = null;
  if (live === "pending") liveDashboard = new Promise<LiveDashboard>(() => {});
  else if (live) liveDashboard = Promise.resolve({ stack: live, step: updateSteps({ ...input, stack: live }).steps[0] });
  return {
    running: RUNNING,
    check: "ok",
    plan,
    awsAccountId: INSTALL,
    steps: updateSteps({ ...input, stack: { status: "unknown" } }),
    liveDashboard,
    dashboard: DASHBOARD,
    checkedAt: new Date(NOW - 2 * 60 * 60 * 1000),
    lastError: null,
    ...over,
  };
}

/** The page's text as a reader sees it: React escapes quotes in markup. */
const decode = (html: string) =>
  html.replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

/** One synchronous render: a Suspense boundary still waiting shows its fallback, as it first paints. */
async function render(view: UpdateView): Promise<string> {
  h.loadUpdateView.mockResolvedValue(view);
  return decode(renderToStaticMarkup(await UpdatesPage()));
}

/** A render that waits for every boundary, as the page reads once the stack has answered. */
async function renderSettled(view: UpdateView): Promise<string> {
  h.loadUpdateView.mockResolvedValue(view);
  const stream = await renderToReadableStream(await UpdatesPage());
  await stream.allReady;
  return decode(await new Response(stream).text());
}

const OPEN_LINKS = {
  ok: true,
  latest: RUNNING,
  stackName: "opsybots-onboarding",
  consoleUrl: "https://eu-west-1.console.aws.amazon.com/cloudformation/home?region=eu-west-1#/stacks?filteringText=opsybots-onboarding",
  cli: "aws cloudformation update-stack --stack-name opsybots-onboarding --region eu-west-1",
  templateUrl: "https://opsybots-artifacts-eu-west-1.s3.eu-west-1.amazonaws.com/cloudformation/v0.42.0/opsybots-onboarding.yaml",
} as const;

beforeEach(() => {
  h.role = "admin";
  h.loadUpdateView.mockReset();
  h.startUpgrade.mockReset();
  h.startUpgrade.mockResolvedValue(OPEN_LINKS);
  h.notFound.mockClear();
});

describe("/settings/updates: who sees it", () => {
  it.each(["viewer", "editor"] as const)("is not found for a %s, and reads nothing", async (role) => {
    h.role = role;
    await expect(UpdatesPage()).rejects.toThrow("NEXT_NOT_FOUND");
    expect(h.notFound).toHaveBeenCalledTimes(1);
    expect(h.loadUpdateView).not.toHaveBeenCalled();
  });
});

describe("/settings/updates: where things stand", () => {
  it("says it is up to date, when it last checked, and offers Check now and the explainer once", async () => {
    const html = await render(makeView());
    expect(html).toContain("OpsyBots is up to date.");
    expect(html).toContain("Last checked 2 hours ago.");
    expect(html).toContain(`>${CHECK_NOW}</button>`);
    expect(html.split(EXPLAINER)).toHaveLength(2);
    expect(html).toContain("The dashboard (this AWS account)");
    expect(html).toContain(">Done<");
    expect(html).not.toContain(OPEN_IN_AWS);
    expect(html).not.toContain("AUTO-REFRESH");
    expect(html).not.toContain("REFRESH-ON-RETURN");
  });

  it("says nothing has been checked yet when no index is stored", async () => {
    const html = await render(makeView({ plan: null, over: { check: "not-checked", checkedAt: null } }));
    expect(html).toContain(NOT_CHECKED_YET);
    expect(html).not.toContain("Last checked");
    expect(html).not.toContain("OpsyBots is up to date.");
    // Step 1 is not claimed done when nothing was checked.
    expect(html).toContain(">Couldn't check<");
    expect(html).not.toContain(">Done<");
    // With no plan there is no target to wait for, so nothing re-reads the page.
    expect(html).not.toContain("REFRESH-ON-RETURN");
  });

  describe("with CheckForUpdates set to no", () => {
    const OFF = { check: "off", checkedAt: null, lastError: null } as const;

    it("says checking is off, how to turn it on and where releases are listed, and offers no Check now", async () => {
      const html = await render(makeView({ plan: null, over: OFF }));
      expect(html).toContain(CHECKS_OFF);
      expect(html).toContain(CHECKS_OFF_DETAIL);
      expect(html).toContain(`href="${RELEASES_LINK.href}"`);
      expect(html).toContain(TURN_ON_CHECKS);
      expect(html).toMatch(/Set <code[^>]*>Check for updates<\/code> to <code[^>]*>yes<\/code>\./);
      expect(html).toContain(`Choose ${UPDATE_STACK}, then`);
      expect(html).toContain(`href="${DASHBOARD.consoleUrl}"`);
      expect(html).not.toContain(CHECK_NOW);
      expect(html).not.toContain("Last checked");
      expect(html).not.toContain(NOT_CHECKED_YET);
    });

    it("never claims to be up to date, or that a check was tried and failed", async () => {
      const html = await render(makeView({ plan: null, over: OFF }));
      expect(html).not.toContain("OpsyBots is up to date.");
      expect(html).toContain(">Not checked<");
      // No steps are shown for the dashboard, so the page must not say that it shows them.
      expect(html).toContain(DASHBOARD_NEEDS_CHECKS);
      expect(html).not.toContain(EXPLAINER);
      expect(html).not.toContain(">Couldn't check<");
      expect(html).not.toContain(">Done<");
      expect(html).not.toContain("REFRESH-ON-RETURN");
    });

    it("still lists an account behind the dashboard's version, with its steps", async () => {
      const html = await render(
        makeView({ plan: null, accounts: [PROD], versions: [{ awsAccountId: PROD.accountId, lowest: "v0.41.0" }], over: OFF }),
      );
      expect(html).toContain(CHECKS_OFF);
      expect(html).toContain("Finish updating OpsyBots: 1 account left.");
      expect(html).toContain(">To do<");
      expect(html).toContain(EXPLAINER);
      expect(h.startUpgrade).toHaveBeenCalledExactlyOnceWith(PROD.accountId);
    });

    it("says to find the stack when its region is unknown, with no broken link", async () => {
      const html = await render(
        makeView({ plan: null, over: { ...OFF, dashboard: { region: null, consoleUrl: null, prefilled: false, templateUrl: null, cli: null, ownBucket: false } } }),
      );
      expect(html).toContain("find the stack this dashboard runs in");
      expect(html).not.toContain("console.aws.amazon.com");
    });
  });

  it("does not call an install with accounts left up to date: it counts them", async () => {
    const one = await render(makeView({ accounts: [PROD], versions: [{ awsAccountId: PROD.accountId, lowest: "v0.41.0" }] }));
    expect(one).toContain("Finish updating OpsyBots: 1 account left.");
    expect(one).not.toContain("OpsyBots is up to date.");

    const STAGING = { accountId: "333344445555", label: "Staging", region: "us-east-1" };
    const two = await render(
      makeView({
        accounts: [PROD, STAGING],
        versions: [
          { awsAccountId: PROD.accountId, lowest: "v0.41.0" },
          { awsAccountId: STAGING.accountId, lowest: "v0.40.0" },
        ],
      }),
    );
    expect(two).toContain("Finish updating OpsyBots: 2 accounts left.");
    expect(two).not.toContain("OpsyBots is up to date.");
  });

  it("says the last check did not finish, with its stored error", async () => {
    const html = await render(makeView({ over: { lastError: "index:http-503" } }));
    expect(html).toContain(LAST_CHECK_FAILED);
    expect(html).toContain("index:http-503");
  });
});

describe("/settings/updates: step 1, the dashboard", () => {
  it("offers the target with the dashboard's console steps, its link, its template and its command", async () => {
    const html = await render(makeView({ plan: { ...NO_PLAN, target: TARGET } }));
    expect(html).toContain("You're on v0.42.0. v0.43.0 is ready.");
    expect(html).toContain(">To do<");
    expect(html).toContain(`href="${DASHBOARD.consoleUrl}"`);
    expect(html).toContain(`>${OPEN_IN_AWS}`);
    for (const step of consoleSteps("dashboard", { awsAccountId: INSTALL, version: "v0.43.0", templateUrl: DASHBOARD.templateUrl, prefilled: false })) {
      expect(html).toContain(step.text);
    }
    expect(html).toContain(`>${DASHBOARD.templateUrl}</code>`);
    expect(html).toContain(`>${DASHBOARD.cli}</code>`);
    expect(html).not.toContain("AUTO-REFRESH");
  });

  it("from a link that opens the update with the template filled in, shows the address to check, not a paste", async () => {
    const prefilled = {
      ...DASHBOARD,
      consoleUrl: `https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/update/template?stackId=x&templateURL=${encodeURIComponent(DASHBOARD.templateUrl)}`,
      prefilled: true,
    };
    const html = await render(makeView({ plan: { ...NO_PLAN, target: TARGET }, over: { dashboard: prefilled } }));
    expect(html).toContain(`href="${prefilled.consoleUrl}"`);
    const steps = consoleSteps("dashboard", { awsAccountId: INSTALL, version: "v0.43.0", templateUrl: DASHBOARD.templateUrl, prefilled: true });
    for (const step of steps) expect(html).toContain(step.text);
    expect(html).toContain("Check that the Amazon S3 URL box holds this address.");
    expect(html).not.toContain("paste this address");
    expect(html).toContain(`>${DASHBOARD.templateUrl}</code>`);
  });

  // Open in AWS opens the console in a new tab and the update starts there, so a page that
  // re-read itself only once it had seen "in progress" would never notice. While step 1 is to do it
  // re-reads when the admin comes back to the tab and every minute; the wait line's "it checks for you"
  // depends on it.
  it("re-reads the page on return and every minute while step 1 is to do, even with no stack id", async () => {
    const html = await render(makeView({ plan: { ...NO_PLAN, target: TARGET } }));
    expect(html).toContain(">To do<");
    expect(html).toContain("REFRESH-ON-RETURN-60000");
    expect(html.split("REFRESH-ON-RETURN").length - 1).toBe(1);
  });

  it("keeps re-reading every minute when the stack could not be read mid-update: the step reads to do", async () => {
    const html = await renderSettled(makeView({ plan: { ...NO_PLAN, target: TARGET }, live: { status: "unknown" } }));
    expect(html).toContain(">To do<");
    expect(html).toContain("REFRESH-ON-RETURN-60000");
    expect(html.split("REFRESH-ON-RETURN").length - 1).toBe(1);
  });

  it("mounts no re-read once step 1 is done, even with accounts left", async () => {
    const html = await render(makeView({ accounts: [PROD], versions: [{ awsAccountId: PROD.accountId, lowest: "v0.41.0" }] }));
    expect(html).toContain("Finish updating OpsyBots: 1 account left.");
    expect(html).not.toContain("REFRESH-ON-RETURN");
    expect(html).not.toContain("AUTO-REFRESH");
  });

  it("tells the admin to open the stack in the console when the region is unknown, with no link", async () => {
    const html = await render(
      makeView({ plan: { ...NO_PLAN, target: TARGET }, over: { dashboard: { region: null, consoleUrl: null, prefilled: false, templateUrl: null, cli: null, ownBucket: false } } }),
    );
    expect(html).toContain(DASHBOARD_REGION_UNKNOWN);
    expect(html).not.toContain(OPEN_IN_AWS);
  });

  it("reads the stack inside its own Suspense boundary, so the rest of the page never waits on it", async () => {
    const view = makeView({ plan: { ...NO_PLAN, target: TARGET }, accounts: [PROD], live: "pending" });
    const html = await render(view);
    // The read has not answered: step 1 shows its to-do steps, and everything else is on the page.
    expect(html).toContain("You're on v0.42.0. v0.43.0 is ready.");
    expect(html).toContain(EXPLAINER);
    expect(html).toContain("Leave every setting as it is.");
    expect(html).toContain("Production (account 2109-8765-4321)");
    expect(html).not.toContain("AUTO-REFRESH");
    expect(html).toContain("REFRESH-ON-RETURN-60000");

    const found: ReactElement[] = [];
    const walk = (node: ReactNode): void => {
      if (Array.isArray(node)) return node.forEach(walk);
      if (!isValidElement(node)) return;
      if (node.type === Suspense) found.push(node);
      walk((node.props as { children?: ReactNode }).children);
    };
    walk(UpdateChecklist({ view, accountLinks: {} }));
    expect(found).toHaveLength(1);
    expect(((found[0]!.props as { children: ReactElement }).children).type).toBe(LiveDashboardStep);
  });

  it("shows an update in progress and re-reads the page every 15 seconds while it runs", async () => {
    const html = await renderSettled(makeView({ plan: { ...NO_PLAN, target: TARGET }, accounts: [PROD], live: { status: "in-progress" } }));
    expect(html).toContain(IN_PROGRESS_DASHBOARD);
    expect(html).toContain(">Updating<");
    expect(html).toContain("AUTO-REFRESH-EVERY-15000");
    expect(html.split("AUTO-REFRESH").length - 1).toBe(1);
    // Coming back to the tab re-reads it too; the 15-second refresh is the interval, so it has none.
    expect(html).toContain("REFRESH-ON-RETURN-NO-INTERVAL");
    expect(html.split("REFRESH-ON-RETURN").length - 1).toBe(1);
    expect(html).not.toContain("Leave every setting as it is.");
  });

  it("shows a failed update with the reason AWS gave, unwrapped, and the steps again, without re-reading", async () => {
    const reason =
      "Received response status [FAILED] from custom resource. Message returned: The findings bucket name is already taken. Nothing was changed. (RequestId: 0f1e2d3c)";
    const html = await renderSettled(makeView({ plan: { ...NO_PLAN, target: TARGET }, live: { status: "rolled-back", reason, nestedStackId: null } }));
    expect(html).toContain(FAILED_DASHBOARD);
    expect(html).toContain(failureDetail("The findings bucket name is already taken. Nothing was changed."));
    expect(html).not.toContain("Received response status");
    expect(html).toContain(">Didn't finish<");
    expect(html).toContain("Leave every setting as it is.");
    expect(html).not.toContain("AUTO-REFRESH");
    // A retry starts in the console's tab too, so coming back re-reads the page; nothing re-reads on a timer.
    expect(html).toContain("REFRESH-ON-RETURN-NO-INTERVAL");
  });

  it("links to the nested stack's events when step 1 failed inside the agents stack", async () => {
    const nestedStackId = "arn:aws:cloudformation:us-east-1:123456789012:stack/opsybots-dashboard-AgentsStack-ABC/9a8b7c6d";
    const html = await renderSettled(
      makeView({
        plan: { ...NO_PLAN, target: TARGET },
        live: { status: "rolled-back", reason: "Embedded stack failed: [CostWatchdogFunction]", nestedStackId },
      }),
    );
    expect(html).toContain(AGENTS_STACK_EVENTS_LINK);
    expect(html).toContain(
      `href="https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/events?stackId=${encodeURIComponent(nestedStackId)}"`,
    );
    // And a failure in the dashboard itself carries no such link.
    const plain = await renderSettled(
      makeView({ plan: { ...NO_PLAN, target: TARGET }, live: { status: "rolled-back", reason: "Nothing was changed.", nestedStackId: null } }),
    );
    expect(plain).not.toContain(AGENTS_STACK_EVENTS_LINK);
  });

  it("titles step 1 with the agents when it includes the dashboard's own account", async () => {
    const managed = { ...PROD, managedByStack: "arn:aws:cloudformation:us-east-1:123456789012:stack/opsybots-dashboard/x" };
    const html = await render(makeView({ accounts: [managed] }));
    expect(html).toContain(DASHBOARD_WITH_AGENTS_STEP_TITLE);
    expect(html).not.toContain(PROD.label);
    expect(await render(makeView({ accounts: [PROD] }))).not.toContain(DASHBOARD_WITH_AGENTS_STEP_TITLE);
  });

  it("links the fix for an update AWS could not roll back, and offers no steps until it is fixed", async () => {
    const html = await renderSettled(makeView({ plan: { ...NO_PLAN, target: TARGET }, live: { status: "rollback-failed" } }));
    expect(html).toContain(ROLLBACK_FAILED_DASHBOARD);
    expect(html).toContain(`href="${ROLLBACK_FAILED_LINK.href}"`);
    expect(html).toContain(ROLLBACK_FAILED_LINK.label);
    expect(html).not.toContain("Leave every setting as it is.");
    expect(html).not.toContain("AUTO-REFRESH");
    expect(html).toContain("REFRESH-ON-RETURN-NO-INTERVAL");
  });
});

describe("/settings/updates: an install with its own bucket", () => {
  it("reminds an install with its own bucket to copy the target first, and only then", async () => {
    const mirrored = { ...DASHBOARD, ownBucket: true };
    expect(await render(makeView({ plan: { ...NO_PLAN, target: TARGET }, over: { dashboard: mirrored } }))).toContain(mirrorNote("v0.43.0"));
    expect(await render(makeView({ plan: { ...NO_PLAN, target: TARGET } }))).not.toContain("into your bucket");
    expect(await render(makeView({ over: { dashboard: mirrored } }))).not.toContain("into your bucket");
  });
});

describe("/settings/updates: the account steps", () => {
  it("shows an account that could not be read as such, with its page and Check again", async () => {
    const html = await render(makeView({ accounts: [PROD] }));
    expect(html).toContain("Production (account 2109-8765-4321)");
    expect(html).toContain(UNKNOWN_ACCOUNT);
    expect(html).toContain(`href="/accounts/${PROD.accountId}"`);
    expect(html).toContain(ACCOUNT_PAGE_LINK);
    expect(html).toContain(`>${CHECK_AGAIN}</button>`);
    expect(h.startUpgrade).not.toHaveBeenCalled();
  });

  it("holds an account behind step 1 while the dashboard has an update to take", async () => {
    const html = await render(makeView({ plan: { ...NO_PLAN, target: TARGET }, accounts: [PROD], versions: [{ awsAccountId: PROD.accountId, lowest: "v0.42.0" }] }));
    expect(html).toContain(`>${AFTER_STEP_1}<`);
    expect(html).not.toContain(CHECK_AGAIN);
    expect(h.startUpgrade).not.toHaveBeenCalled();
  });

  it("walks an account behind the dashboard through its own steps, naming its stack, with Check again", async () => {
    const html = await render(makeView({ accounts: [PROD], versions: [{ awsAccountId: PROD.accountId, lowest: "v0.41.0" }] }));
    expect(h.startUpgrade).toHaveBeenCalledExactlyOnceWith(PROD.accountId);
    expect(html).toContain(">To do<");
    expect(html).toContain(`href="${OPEN_LINKS.consoleUrl}"`);
    for (const step of consoleSteps("account", {
      awsAccountId: PROD.accountId,
      version: RUNNING,
      templateUrl: OPEN_LINKS.templateUrl,
      prefilled: false,
      stackName: "opsybots-onboarding",
    })) {
      expect(html).toContain(step.text);
    }
    expect(html).toContain("In that list, choose opsybots-onboarding to open it.");
    expect(html).toContain(`>${OPEN_LINKS.cli}</code>`);
    expect(html).toContain(`>${CHECK_AGAIN}</button>`);
  });

  it("says why an account's steps cannot be shown, with its page, when its links cannot be made", async () => {
    h.startUpgrade.mockResolvedValue({ ok: false, message: "This account's CloudFormation stack name isn't on record." });
    const html = await render(makeView({ accounts: [PROD], versions: [{ awsAccountId: PROD.accountId, lowest: "v0.41.0" }] }));
    expect(html).toContain("This account's CloudFormation stack name isn't on record.");
    expect(html).toContain(`href="/accounts/${PROD.accountId}"`);
    expect(html).toContain(`>${CHECK_AGAIN}</button>`);
  });

  it("ticks off an account already on the dashboard's version, with no steps and no button", async () => {
    const html = await render(makeView({ accounts: [PROD], versions: [{ awsAccountId: PROD.accountId, lowest: RUNNING }] }));
    expect(html.match(/>Done</g)).toHaveLength(2);
    expect(html).not.toContain(CHECK_AGAIN);
    expect(h.startUpgrade).not.toHaveBeenCalled();
  });
});
