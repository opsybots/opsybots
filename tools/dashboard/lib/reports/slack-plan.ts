// SPDX-License-Identifier: Apache-2.0
import type { SlackChannel } from "../tenancy/slack-channels-repo";

/**
 * Which account's weekly brief goes to which Slack channel. Pure, so the delivery job, the
 * repository and the settings screen all decide it the same way.
 */

/** The ledger's `channel` value for a named Slack channel. */
export function slackLedgerChannel(channelId: string): string {
  return `slack:${channelId}`;
}

/** Anything but "every" covers only the ticked accounts, so an unknown value sends less. */
export function channelCovers(
  c: Pick<SlackChannel, "coverage" | "accountIds">,
  accountId: string,
): boolean {
  return c.coverage === "every" || c.accountIds.includes(accountId);
}

/** Whether the channel covers at least one of these accounts. */
export function coversAny(
  c: Pick<SlackChannel, "coverage" | "accountIds">,
  accountIds: string[],
): boolean {
  return accountIds.some((id) => channelCovers(c, id));
}

/** The "selected" channels that tick this account, alone or with others. */
export function channelsTicking(channels: SlackChannel[], accountId: string): string[] {
  return channels
    .filter((c) => c.coverage !== "every" && c.accountIds.includes(accountId))
    .map((c) => c.name);
}

/** The channels that cover this account. A failing one is not getting its brief, so it is apart. */
export function channelsFor(
  channels: SlackChannel[],
  accountId: string,
): { posting: string[]; notWorking: string[] } {
  const covering = channels.filter((c) => channelCovers(c, accountId));
  return {
    posting: covering.filter((c) => !c.failingSince).map((c) => c.name),
    notWorking: covering.filter((c) => c.failingSince).map((c) => c.name),
  };
}

/**
 * The "selected" channels whose one tick is this account, so removing it leaves them with none. It
 * counts ticks, not active accounts.
 */
export function channelsOnlyFor(channels: SlackChannel[], accountId: string): string[] {
  return channels
    .filter((c) => c.coverage !== "every" && c.accountIds.length === 1 && c.accountIds[0] === accountId)
    .map((c) => c.name);
}

export interface SlackPost {
  accountId: string;
  channelId: string;
}

/**
 * The posts still to send: each active account to each channel that covers it, unless the ledger
 * already has that pair or the channel is waiting to retry.
 */
export function planSlackPosts(a: {
  accountIds: string[];
  channels: SlackChannel[];
  delivered: { accountId: string; channel: string }[];
  now: Date;
}): SlackPost[] {
  const sent = new Set(a.delivered.map((d) => `${d.accountId} ${d.channel}`));
  const ready = a.channels.filter((c) => !c.retryAt || c.retryAt <= a.now);
  return a.accountIds.flatMap((accountId) =>
    ready
      .filter(
        (c) => channelCovers(c, accountId) && !sent.has(`${accountId} ${slackLedgerChannel(c.id)}`),
      )
      .map((c) => ({ accountId, channelId: c.id })),
  );
}
