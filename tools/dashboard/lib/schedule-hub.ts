// SPDX-License-Identifier: Apache-2.0
// Pure view model for the read-only Schedule hub. No I/O. Aggregates already-loaded inputs
// (agent health, the user's email preference, the Slack channels that get the account's brief).
import { NO_SCHEDULE, type AgentHealthRow } from "@/lib/fleet/health";
import { channelCovers } from "@/lib/reports/slack-plan";
import type { SlackChannel } from "@/lib/tenancy/slack-channels-repo";

export interface ScheduleView {
  /** When the agents run, one sentence per schedule. From agentScheduleLines. */
  agentLines: string[];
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

function nameList(names: string[]): string {
  return names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
}

/** More names than this read as a list to get through, so the biggest group is counted instead. */
const NAMED_AT_MOST = 3;

/**
 * When the agents run, one sentence per schedule, so that ten agents on one schedule are one line.
 * The smaller groups come first and by name, because they are the exceptions.
 *
 * A paused agent is described as paused and never by its schedule, which will not fire. A cadence is
 * printed exactly as `humanizeSchedule` produced it, as the agent cards print it.
 */
export function agentScheduleLines(
  rows: Pick<AgentHealthRow, "displayName" | "scheduleSummary" | "paused">[],
): string[] {
  const groups = new Map<string, string[]>();
  for (const r of rows) {
    const key = r.paused ? "paused" : r.scheduleSummary;
    groups.set(key, [...(groups.get(key) ?? []), r.displayName]);
  }
  const bySize = [...groups].sort(([, a], [, b]) => a.length - b.length);
  return bySize.map(([key, names], i) => {
    const counted = i === bySize.length - 1 && names.length > NAMED_AT_MOST;
    const who = !counted
      ? nameList(names)
      : bySize.length === 1
        ? `All ${names.length} agents`
        : `The other ${names.length} agents`;
    const one = names.length === 1;
    if (key === "paused") return `${who} ${one ? "is" : "are"} paused`;
    if (key === NO_SCHEDULE) return `${who} ${one ? "has" : "have"} no schedule`;
    return `${who} ${one ? "runs" : "run"} ${key}`;
  });
}

export function buildScheduleView(input: ScheduleViewInput): ScheduleView {
  const agentLines = agentScheduleLines(input.health ?? []);
  return {
    agentLines,
    agentsAvailable: agentLines.length > 0,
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
