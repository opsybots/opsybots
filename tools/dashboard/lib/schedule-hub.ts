// SPDX-License-Identifier: Apache-2.0
// Pure view model for the read-only Schedule hub. No I/O. Aggregates already-loaded inputs
// (agent health, the user's email preference, the Slack channels that get the account's brief).
import type { AgentHealthRow } from "@/lib/fleet/health";
import { channelCovers } from "@/lib/reports/slack-plan";
import type { SlackChannel } from "@/lib/tenancy/slack-channels-repo";

export interface ScheduleAgentRow {
  name: string;
  cadence: string;
  lastRun: string;
}

export interface ScheduleView {
  agents: ScheduleAgentRow[];
  agentsAvailable: boolean;
  accountId: string | null;
  report: { cadence: string };
  delivery: {
    /** `not_set_up` when this install has no sender address, whatever the person chose: the weekly
     *  email is on for everyone by default, so their choice alone would promise an email that
     *  can't be sent. */
    email: "subscribed" | "unsubscribed" | "not_set_up";
    /** The channels that get this account's brief, [] for none. */
    slack: string[] | "hidden";
  };
}

export interface ScheduleViewInput {
  /** Agent health rows for the selected account, or null when there is no reachable account. */
  health: AgentHealthRow[] | null;
  accountId: string | null;
  /** From reportEmailConfigured. */
  emailConfigured: boolean;
  emailSubscribed: boolean;
  /** From slackChannelNames. */
  slackChannels: string[];
  isAdmin: boolean;
}

/** The names of the channels that cover this account. A failing one says so, because its brief is
 *  not arriving. */
export function slackChannelNames(channels: SlackChannel[], accountId: string): string[] {
  return channels
    .filter((c) => channelCovers(c, accountId))
    .map((c) => (c.failingSince ? `${c.name} (not working)` : c.name));
}

export function buildScheduleView(input: ScheduleViewInput): ScheduleView {
  const agents: ScheduleAgentRow[] = (input.health ?? []).map((r) => ({
    name: r.displayName,
    cadence: r.scheduleSummary,
    lastRun: r.lastRunLabel,
  }));
  return {
    agents,
    agentsAvailable: agents.length > 0,
    accountId: input.accountId,
    report: { cadence: "every Monday" },
    delivery: {
      email: !input.emailConfigured
        ? "not_set_up"
        : input.emailSubscribed
          ? "subscribed"
          : "unsubscribed",
      // The line is about an account, so there is none without one.
      slack: input.isAdmin && input.accountId ? input.slackChannels : "hidden",
    },
  };
}
