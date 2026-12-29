// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { agentScheduleLines, buildScheduleView, slackChannelNames } from "./schedule-hub";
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
  it("says when the agents run and carries the accountId", () => {
    const v = buildScheduleView({
      health: [row(), row({ displayName: "Drift Watcher", scheduleSummary: "daily", lastRunLabel: "5h ago" })],
      accountId: "111122223333", emailConfigured: true, emailSubscribed: true, slackChannels: [], isAdmin: true,
    });
    expect(v.agentLines).toEqual(["Cost Watchdog runs weekly (Mon)", "Drift Watcher runs daily"]);
    expect(v.agentsAvailable).toBe(true);
    expect(v.accountId).toBe("111122223333");
    expect(v.report.cadence).toBe("every Monday");
  });
  it("marks agents unavailable when health is null (no reachable account) or empty", () => {
    for (const health of [null, [] as AgentHealthRow[]]) {
      const v = buildScheduleView({ health, accountId: null, emailConfigured: true, emailSubscribed: false, slackChannels: [], isAdmin: false });
      expect(v.agentLines).toEqual([]);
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

describe("agentScheduleLines", () => {
  const rows = (n: number, over: Partial<AgentHealthRow> = {}) =>
    Array.from({ length: n }, (_, i) => row({ displayName: `Agent ${i + 1}`, ...over }));

  it("is one line when every agent shares a schedule", () => {
    expect(agentScheduleLines(rows(10))).toEqual(["All 10 agents run weekly (Mon)"]);
  });

  it("names the exceptions first and counts the rest", () => {
    expect(
      agentScheduleLines([
        ...rows(7),
        row({ displayName: "IAM Auditor", scheduleSummary: "daily" }),
        row({ displayName: "Threat Digest", scheduleSummary: "daily" }),
        row({ displayName: "Cost Watchdog", scheduleSummary: "monthly" }),
      ]),
    ).toEqual([
      "Cost Watchdog runs monthly",
      "IAM Auditor and Threat Digest run daily",
      "The other 7 agents run weekly (Mon)",
    ]);
  });

  it("names every agent when there are only a few", () => {
    expect(agentScheduleLines(rows(3))).toEqual(["Agent 1, Agent 2 and Agent 3 run weekly (Mon)"]);
  });

  // Its rules are still there but disabled, and scheduleSummary describes one of them.
  it("never gives a paused agent the schedule it will not run on", () => {
    const lines = agentScheduleLines([...rows(4), row({ displayName: "Drift Watcher", paused: true })]);
    expect(lines).toEqual(["Drift Watcher is paused", "The other 4 agents run weekly (Mon)"]);
  });

  it("says when an agent has no schedule", () => {
    expect(agentScheduleLines([row({ scheduleSummary: "no schedule" })])).toEqual(["Cost Watchdog has no schedule"]);
    expect(agentScheduleLines(rows(5, { scheduleSummary: "no schedule" }))).toEqual(["All 5 agents have no schedule"]);
  });

  it("prints a cron expression it cannot phrase exactly as given", () => {
    expect(agentScheduleLines([row({ scheduleSummary: "cron(0 6 ? * MON#2 *)" })])).toEqual([
      "Cost Watchdog runs cron(0 6 ? * MON#2 *)",
    ]);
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
