// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

const h = vi.hoisted(() => ({
  role: "admin",
  listSummaries: vi.fn(),
  listChannels: vi.fn(),
  view: null as unknown,
}));

vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: async () => ({ userId: "u-1", tenantId: "t-1", role: h.role }),
}));
vi.mock("@/lib/tenancy/memberships-repo", () => ({
  getMembershipsRepo: () => ({ getWeeklyEmail: async () => true }),
}));
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ listSummariesForTenant: h.listSummaries }),
}));
vi.mock("@/lib/tenancy/slack-channels-repo", () => ({
  getSlackChannelsRepo: () => ({ list: h.listChannels }),
}));
// Client components that reach server actions; what they render is not what these tests are about.
vi.mock("./toggle", () => ({ WeeklyEmailToggle: () => "weekly-email-toggle" }));
vi.mock("./slack-section", () => ({
  SlackSection: ({ view }: { view: unknown }) => {
    h.view = view;
    return "slack-section";
  },
}));

const { default: NotificationsPage } = await import("./page");

async function render(): Promise<string> {
  return renderToStaticMarkup(await NotificationsPage());
}

// A new AWS account cannot send report email until SES is set up in it, while Slack needs nothing,
// so the page says so beside email delivery.
describe("/settings/notifications", () => {
  beforeEach(() => {
    h.role = "admin";
    h.view = null;
    h.listSummaries.mockReset().mockResolvedValue([
      { accountId: "111111111111", label: "Acme Retail", status: "active" },
    ]);
    h.listChannels.mockReset().mockResolvedValue([]);
    vi.stubEnv("REPORT_FROM_EMAIL", "reports@example.com");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("says, beside the email toggle, that email needs SES set up in this account", async () => {
    const html = await render();
    expect(html).toContain("Amazon SES in this AWS account");
    expect(html).toContain("a verified sender identity");
    expect(html).toContain("production access");
    expect(html.indexOf("weekly-email-toggle")).toBeLessThan(html.indexOf("Amazon SES"));
    expect(html.indexOf("Amazon SES")).toBeLessThan(html.indexOf("slack-section"));
  });

  it("says no email can be sent, and names the setting, when the stack has no sender address", async () => {
    vi.stubEnv("REPORT_FROM_EMAIL", undefined);
    const html = await render();
    expect(html).toContain("Email is not set up on this install, so nobody gets the weekly report by email");
    expect(html).toContain("Report sender email");
    expect(html).toContain("Amazon SES in this AWS account");
    expect(html).toContain("production access");
    // The choice stays, so it is already made when someone sets email up.
    expect(html).toContain("weekly-email-toggle");
  });

  it("does not say so once there is one", async () => {
    expect(await render()).not.toContain("not set up on this install");
  });

  it("says Slack works immediately", async () => {
    expect(await render()).toContain("Slack delivery works immediately");
  });

  it("gives an admin the Slack section, built from every account and channel", async () => {
    await render();
    expect(h.listSummaries).toHaveBeenCalledWith("t-1", { kind: "all" });
    expect(h.listChannels).toHaveBeenCalledWith("t-1");
    expect(h.view).toEqual({
      kind: "single",
      account: { accountId: "111111111111", name: "Acme Retail", active: true },
      channel: null,
    });
  });

  it.each(["editor", "viewer"])("shows a %s no Slack section and reads nothing", async (role) => {
    h.role = role;
    expect(await render()).not.toContain("slack-section");
    expect(h.listSummaries).not.toHaveBeenCalled();
    expect(h.listChannels).not.toHaveBeenCalled();
  });
});
