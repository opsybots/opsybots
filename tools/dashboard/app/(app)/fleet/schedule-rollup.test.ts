// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { ReactElement } from "react";
import { AwsAccessError } from "@/lib/aws/errors";

const resolveTenant = vi.fn();
const currentTenantAccount = vi.fn();
const getWeeklyEmail = vi.fn();
const listSlackChannels = vi.fn();
const getAccountHealth = vi.fn();

// FleetScheduleRollup's dependencies. Mocked wholesale (not via importOriginal) because each of
// these modules reaches getDb()/cookies()/AWS in its own real implementation, none of which exist
// in this test's process; mocking is what lets this file exercise the component without a real
// Postgres or request context.
// currentTenantAccount/getAccountHealth are the pair `cache()`-memoized in account-health.ts and
// shared with agent-grid.tsx's own cadence lookup, and this file still mocks the whole
// module rather than exercising that real, request-scoped memoization.
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: () => resolveTenant() }));
vi.mock("@/lib/tenancy/memberships-repo", () => ({ getMembershipsRepo: () => ({ getWeeklyEmail }) }));
vi.mock("@/lib/tenancy/slack-channels-repo", () => ({ getSlackChannelsRepo: () => ({ list: listSlackChannels }) }));
vi.mock("@/lib/fleet/account-health", () => ({
  currentTenantAccount: () => currentTenantAccount(),
  getAccountHealth: () => getAccountHealth(),
}));

async function render(): Promise<string> {
  const { FleetScheduleRollup } = await import("./schedule-rollup");
  const el = (await FleetScheduleRollup()) as ReactElement;
  return renderToStaticMarkup(el);
}

beforeEach(() => {
  resolveTenant.mockReset();
  currentTenantAccount.mockReset();
  getWeeklyEmail.mockReset();
  listSlackChannels.mockReset();
  getAccountHealth.mockReset();
});

describe("FleetScheduleRollup", () => {
  // A bare <ErrorBanner/> sits above no
  // heading at all, so a platform-origin failure ("could not finish loading this page") reads as
  // the WHOLE page having failed when only this section did, right beside a fully-rendered agent
  // grid. The heading has to survive onto the error path, not just the success path, for the two
  // independently-failing sections to actually read as independent to a viewer.
  it("renders the error banner AND keeps the section heading when its load throws AwsAccessError", async () => {
    resolveTenant.mockResolvedValue({ userId: "u1", tenantId: "t1", role: "editor" });
    // Role "editor" so no Slack channel is read, keeping this test focused on the one failure
    // path.
    currentTenantAccount.mockRejectedValue(
      new AwsAccessError(
        "the control plane encryption key",
        "AccessDeniedException",
        "denied",
        "platform",
      ),
    );
    getWeeklyEmail.mockResolvedValue(false);

    const html = await render();

    expect(html).toContain("Schedules");
    expect(html).toContain("AccessDeniedException");
    expect(getAccountHealth).not.toHaveBeenCalled();
  });

  describe("the Email line", () => {
    async function emailLine(sender: string | undefined, subscribed: boolean): Promise<string> {
      vi.stubEnv("REPORT_FROM_EMAIL", sender);
      resolveTenant.mockResolvedValue({ userId: "u1", tenantId: "t1", role: "viewer" });
      currentTenantAccount.mockResolvedValue(null);
      getWeeklyEmail.mockResolvedValue(subscribed);
      const html = await render();
      vi.unstubAllEnvs();
      return /Email: <span[^>]*>([^<]*)</.exec(html)?.[1] ?? "";
    }

    // The weekly email is on for everyone by default, so an install with no sender told every
    // person they were subscribed to an email it can't send.
    it("says email is not set up when the stack has no sender address", async () => {
      expect(await emailLine(undefined, true)).toBe("Not set up on this install");
      expect(await emailLine("", false)).toBe("Not set up on this install");
    });

    it("gives the person's own choice when it has one", async () => {
      expect(await emailLine("reports@example.com", true)).toBe("You are subscribed");
      expect(await emailLine("reports@example.com", false)).toBe("Not subscribed");
    });
  });

  describe("the Slack line", () => {
    const channel = (name: string, coverage: "every" | "selected", accountIds: string[] = []) => ({
      id: name, name, coverage, accountIds, revision: 1, lastPostedAt: null, testedAt: null,
      failingSince: null, lastError: null, retryAt: null,
    });

    function signedIn(role: "admin" | "editor" | "viewer", accountId: string | null = "111122223333") {
      resolveTenant.mockResolvedValue({ userId: "u1", tenantId: "t1", role });
      currentTenantAccount.mockResolvedValue(accountId ? { accountId } : null);
      getAccountHealth.mockResolvedValue({ rows: [] });
      getWeeklyEmail.mockResolvedValue(false);
    }

    /** The page's words, without its markup. */
    const text = (html: string) => html.replace(/<[^>]*>/g, "").replaceAll("&#x27;", "'");

    it("names the channels that cover the account, for an admin", async () => {
      signedIn("admin");
      listSlackChannels.mockResolvedValue([
        channel("MSP internal", "every"),
        channel("Other client", "selected", ["999900001111"]),
        channel("Acme Retail", "selected", ["111122223333"]),
      ]);

      const words = text(await render());

      expect(words).toContain("Slack: MSP internal, Acme Retail");
      expect(words).not.toContain("Other client");
      expect(listSlackChannels).toHaveBeenCalledWith("t1");
    });

    it("tells an admin the account is not posted to Slack when no channel covers it", async () => {
      signedIn("admin");
      listSlackChannels.mockResolvedValue([channel("Other client", "selected", ["999900001111"])]);

      expect(text(await render())).toContain("Slack: This account isn't posting to Slack");
    });

    it("has no Slack line for an admin with no connected account", async () => {
      signedIn("admin", null);
      listSlackChannels.mockResolvedValue([channel("MSP internal", "every")]);

      expect(text(await render())).not.toContain("Slack:");
    });

    it.each(["editor", "viewer"] as const)("has no Slack line and reads no channel for the %s role", async (role) => {
      signedIn(role);

      expect(text(await render())).not.toContain("Slack:");
      expect(listSlackChannels).not.toHaveBeenCalled();
    });
  });
});
