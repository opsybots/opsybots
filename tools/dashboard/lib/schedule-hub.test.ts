// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildScheduleView, slackChannelNames } from "./schedule-hub";
import type { AgentHealthRow } from "@/lib/fleet/health";
import type { SlackChannel } from "@/lib/tenancy/slack-channels-repo";

function row(over: Partial<AgentHealthRow> = {}): AgentHealthRow {
  return {
    agentId: "cost-watchdog", displayName: "Cost Watchdog", status: "healthy", deployed: true,
    paused: false, scheduleSummary: "weekly (Mon)", deployedVersion: "v1", artifactVersion: "v1",
    upgradeAvailable: false, lastRunAgeMs: 0, lastRunLabel: "2d ago", lastError: null,
    attention: false, rules: [],
    ...over,
  } as AgentHealthRow;
}

describe("buildScheduleView", () => {
  it("maps agent health rows to name/cadence/lastRun and carries the accountId", () => {
    const v = buildScheduleView({
      health: [row(), row({ displayName: "Drift Watcher", scheduleSummary: "daily", lastRunLabel: "5h ago" })],
      accountId: "111122223333", emailConfigured: true, emailSubscribed: true, slackChannels: [], isAdmin: true,
    });
    expect(v.agents).toEqual([
      { name: "Cost Watchdog", cadence: "weekly (Mon)", lastRun: "2d ago" },
      { name: "Drift Watcher", cadence: "daily", lastRun: "5h ago" },
    ]);
    expect(v.agentsAvailable).toBe(true);
    expect(v.accountId).toBe("111122223333");
    expect(v.report.cadence).toBe("every Monday");
  });
  it("marks agents unavailable when health is null (no reachable account) or empty", () => {
    for (const health of [null, [] as AgentHealthRow[]]) {
      const v = buildScheduleView({ health, accountId: null, emailConfigured: true, emailSubscribed: false, slackChannels: [], isAdmin: false });
      expect(v.agents).toEqual([]);
      expect(v.agentsAvailable).toBe(false);
    }
  });
  it("reflects the email subscription state", () => {
    expect(buildScheduleView({ health: null, accountId: null, emailConfigured: true, emailSubscribed: true, slackChannels: [], isAdmin: false }).delivery.email).toBe("subscribed");
    expect(buildScheduleView({ health: null, accountId: null, emailConfigured: true, emailSubscribed: false, slackChannels: [], isAdmin: false }).delivery.email).toBe("unsubscribed");
  });
  it("reports email as not set up whatever the person chose, because nothing can be sent", () => {
    for (const emailSubscribed of [true, false]) {
      expect(buildScheduleView({ health: null, accountId: null, emailConfigured: false, emailSubscribed, slackChannels: [], isAdmin: false }).delivery.email).toBe("not_set_up");
    }
  });
  it("names the Slack channels for an admin with a connected account, in the order given", () => {
    const v = buildScheduleView({ health: null, accountId: "111122223333", emailConfigured: true, emailSubscribed: false, slackChannels: ["MSP internal", "Acme Retail"], isAdmin: true });
    expect(v.delivery.slack).toEqual(["MSP internal", "Acme Retail"]);
  });
  it("tells an admin that no channel gets the account", () => {
    expect(buildScheduleView({ health: null, accountId: "111122223333", emailConfigured: true, emailSubscribed: false, slackChannels: [], isAdmin: true }).delivery.slack).toEqual([]);
  });
  it("hides Slack from anyone but an admin, and with no connected account", () => {
    expect(buildScheduleView({ health: null, accountId: "111122223333", emailConfigured: true, emailSubscribed: false, slackChannels: ["MSP internal"], isAdmin: false }).delivery.slack).toBe("hidden");
    expect(buildScheduleView({ health: null, accountId: null, emailConfigured: true, emailSubscribed: false, slackChannels: ["MSP internal"], isAdmin: true }).delivery.slack).toBe("hidden");
  });
});

describe("slackChannelNames", () => {
  const channel = (over: Partial<SlackChannel> & { name: string }): SlackChannel => ({
    id: over.name, coverage: "every", accountIds: [], revision: 1, lastPostedAt: null, testedAt: null,
    failingSince: null, lastError: null, retryAt: null, ...over,
  });

  it("keeps the channels that cover the account, in the order given", () => {
    const channels = [
      channel({ name: "Zulu" }),
      channel({ name: "Other client", coverage: "selected", accountIds: ["999900001111"] }),
      channel({ name: "Acme Retail", coverage: "selected", accountIds: ["111122223333"] }),
    ];
    expect(slackChannelNames(channels, "111122223333")).toEqual(["Zulu", "Acme Retail"]);
  });
  it("says so when a covering channel's posts are failing", () => {
    const channels = [channel({ name: "Acme Retail", failingSince: new Date("2026-12-21T00:00:00Z") })];
    expect(slackChannelNames(channels, "111122223333")).toEqual(["Acme Retail (not working)"]);
  });
});
