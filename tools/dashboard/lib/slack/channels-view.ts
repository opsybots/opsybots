// SPDX-License-Identifier: Apache-2.0
/** What the server and the Slack channels screen share. Pure, so a client component can use it. */
import { accountDisplayName } from "@/lib/account-name";
import { formatDate } from "@/lib/format";
import { channelCovers, coversAny } from "@/lib/reports/slack-plan";
import type { SlackChannel, SlackCoverage } from "@/lib/tenancy/slack-channels-repo";
import { slackErrorSentence } from "./errors";

/** The longest channel name, counted in code points, so an emoji is never cut in half. */
export const SLACK_CHANNEL_NAME_MAX = 80;

/** A run of control characters (C0 and DEL), which a channel name may not hold. */
export const SLACK_NAME_CONTROLS = /[\x00-\x1F\x7F]+/g;

/** The name the one-field form gives a channel: the account's label, made to fit. */
export function slackChannelNameFor(label: string): string {
  const spaced = label.replace(SLACK_NAME_CONTROLS, " ").trim();
  return Array.from(spaced).slice(0, SLACK_CHANNEL_NAME_MAX).join("").trim();
}

/** A channel's `lastPosted` before anything has posted to it. */
export const NOT_POSTED_YET = "Not yet";

export interface SlackAccountOption {
  accountId: string;
  name: string;
  active: boolean;
}

export interface SlackChannelRow {
  id: string;
  revision: number;
  name: string;
  coverage: SlackCoverage;
  accountIds: string[];
  getsBriefsFor: string;
  lastPosted: string;
  status: "working" | "not-working" | "not-tested" | "not-posting";
  problem: string | null;
}

export type SlackView =
  | { kind: "no-accounts" }
  | { kind: "single"; account: SlackAccountOption; channel: SlackChannelRow | null }
  | {
      kind: "list";
      accounts: SlackAccountOption[];
      channels: SlackChannelRow[];
      notPosting: string[];
      onlyEvery: string[];
    };

/** A fixed locale, so the order never depends on the server. */
const BY_NAME = new Intl.Collator("en-US", { sensitivity: "accent", numeric: true });

/** How many accounts "Gets briefs for" names before it counts the rest. */
const NAMED = 3;

/**
 * Every active account, and any other that some channel has ticked, in name order. Two that share a
 * name are both shown with their IDs.
 */
function accountOptions(
  accounts: { accountId: string; label: string; status: string }[],
  channels: SlackChannel[],
): SlackAccountOption[] {
  const ticked = new Set(channels.flatMap((c) => c.accountIds));
  const listed = accounts
    .map((a) => ({ accountId: a.accountId, label: a.label, active: a.status === "active" }))
    .filter((a) => a.active || ticked.has(a.accountId));
  // A tick with no account to go with it still shows, so nobody loses it without knowing.
  for (const a of listed) ticked.delete(a.accountId);
  for (const accountId of ticked) listed.push({ accountId, label: "", active: false });

  const named = listed.map((a) => ({ ...a, name: a.label.trim() || a.accountId }));
  const uses = new Map<string, number>();
  for (const { name } of named) {
    uses.set(name.toLowerCase(), (uses.get(name.toLowerCase()) ?? 0) + 1);
  }

  return named
    .map(({ accountId, label, active, name }) => ({
      accountId,
      name: uses.get(name.toLowerCase())! > 1 ? accountDisplayName(label, accountId) : name,
      active,
    }))
    .sort((a, b) => BY_NAME.compare(a.name, b.name) || BY_NAME.compare(a.accountId, b.accountId));
}

function getsBriefsFor(c: SlackChannel, accounts: SlackAccountOption[]): string {
  if (c.coverage === "every") return "Every account, and ones added later";
  const names = accounts
    .filter((a) => c.accountIds.includes(a.accountId))
    .map((a) => (a.active ? a.name : `${a.name} (not connected)`));
  if (names.length === 0) return "No accounts";
  const shown = names.slice(0, NAMED).join(", ");
  return names.length > NAMED ? `${shown} and ${names.length - NAMED} more` : shown;
}

function channelRow(c: SlackChannel, accounts: SlackAccountOption[]): SlackChannelRow {
  const posting = coversAny(
    c,
    accounts.filter((a) => a.active).map((a) => a.accountId),
  );
  const status = !posting
    ? "not-posting"
    : c.failingSince
      ? "not-working"
      : c.testedAt
        ? "working"
        : "not-tested";
  return {
    id: c.id,
    revision: c.revision,
    name: c.name,
    coverage: c.coverage,
    accountIds: c.accountIds,
    getsBriefsFor: getsBriefsFor(c, accounts),
    lastPosted: c.lastPostedAt ? formatDate(c.lastPostedAt) : NOT_POSTED_YET,
    status,
    problem: status === "not-working" ? slackErrorSentence(c.lastError ?? "") : null,
  };
}

/**
 * What the Slack channels screen shows. The one-account view is only for a single active account
 * with no channel, or one channel for just that account, so no channel is ever hidden.
 */
export function buildSlackView(
  accounts: { accountId: string; label: string; status: string }[],
  channels: SlackChannel[],
): SlackView {
  const options = accountOptions(accounts, channels);
  const active = options.filter((a) => a.active);
  if (active.length === 0 && channels.length === 0) return { kind: "no-accounts" };

  const rows = channels.map((c) => channelRow(c, options));
  const [account] = active;
  const [first] = channels;
  const onlyThisOne =
    !first ||
    (channels.length === 1 &&
      first.coverage === "selected" &&
      first.accountIds.length === 1 &&
      first.accountIds[0] === account?.accountId);
  if (account && active.length === 1 && onlyThisOne) {
    return { kind: "single", account, channel: rows[0] ?? null };
  }

  const every = channels.filter((c) => c.coverage === "every");
  const selected = channels.filter((c) => c.coverage !== "every");
  const coveredBy = (some: SlackChannel[], a: SlackAccountOption) =>
    some.some((c) => channelCovers(c, a.accountId));
  const names = (some: SlackAccountOption[]) => some.map((a) => a.name);
  return {
    kind: "list",
    accounts: options,
    channels: rows,
    notPosting: channels.length ? names(active.filter((a) => !coveredBy(channels, a))) : [],
    // With no channel for only some accounts, there is no client's channel to have forgotten.
    onlyEvery: selected.length
      ? names(active.filter((a) => coveredBy(every, a) && !coveredBy(selected, a)))
      : [],
  };
}
