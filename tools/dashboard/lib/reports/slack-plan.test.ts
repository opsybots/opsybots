// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import type { SlackChannel } from "../tenancy/slack-channels-repo";
import {
  channelCovers,
  channelsFor,
  channelsOnlyFor,
  channelsTicking,
  coversAny,
  planSlackPosts,
  slackLedgerChannel,
} from "./slack-plan";

const A = "111111111111";
const B = "222222222222";
const C = "333333333333";
const NOW = new Date("2026-06-15T12:00:00Z");

function channel(id: string, over: Partial<SlackChannel> = {}): SlackChannel {
  return {
    id,
    name: id,
    coverage: "selected",
    accountIds: [],
    revision: 1,
    lastPostedAt: null,
    testedAt: null,
    failingSince: null,
    lastError: null,
    retryAt: null,
    ...over,
  };
}

const internal = channel("internal", { coverage: "every" });
const clientA = channel("client-a", { accountIds: [A] });
const clientB = channel("client-b", { accountIds: [B] });

const plan = (
  accountIds: string[],
  channels: SlackChannel[],
  delivered: { accountId: string; channel: string }[] = [],
) => planSlackPosts({ accountIds, channels, delivered, now: NOW });

const post = (accountId: string, channelId: string) => ({ accountId, channelId });

describe("slackLedgerChannel", () => {
  it("names the ledger channel after the channel id", () => {
    expect(slackLedgerChannel("abc")).toBe("slack:abc");
  });
});

describe("channelCovers", () => {
  it("covers every account for 'every' and only the ticked ones for 'selected'", () => {
    expect(channelCovers(internal, C)).toBe(true);
    expect(channelCovers(clientA, A)).toBe(true);
    expect(channelCovers(clientA, B)).toBe(false);
  });

  it("treats an unknown coverage as 'selected'", () => {
    const odd = { coverage: "all" as SlackChannel["coverage"], accountIds: [A] };
    expect(channelCovers(odd, A)).toBe(true);
    expect(channelCovers(odd, B)).toBe(false);
  });
});

describe("channelsOnlyFor", () => {
  it("names the 'selected' channels whose one tick is this account", () => {
    const shared = channel("shared", { accountIds: [A, B] });
    const also = channel("alerts", { accountIds: [A] });
    expect(channelsOnlyFor([internal, clientA, clientB, shared, also], A)).toEqual(["client-a", "alerts"]);
  });

  it("names none for an account no channel ticks alone", () => {
    expect(channelsOnlyFor([internal, clientA, channel("empty")], C)).toEqual([]);
  });
});

describe("coversAny", () => {
  it("is true when the channel covers at least one of the accounts", () => {
    expect(coversAny(clientA, [B, A])).toBe(true);
    expect(coversAny(internal, [C])).toBe(true);
  });

  it("is false when it covers none, and when there is no account", () => {
    expect(coversAny(clientA, [B, C])).toBe(false);
    expect(coversAny(internal, [])).toBe(false);
  });
});

describe("channelsTicking", () => {
  it("names the 'selected' channels that tick this account, alone or with others", () => {
    const shared = channel("shared", { accountIds: [B, A] });
    expect(channelsTicking([internal, clientA, clientB, shared], A)).toEqual(["client-a", "shared"]);
  });

  it("never names an 'every' channel, whatever its ticks", () => {
    expect(channelsTicking([channel("internal", { coverage: "every", accountIds: [A] })], A)).toEqual([]);
  });
});

describe("channelsFor", () => {
  it("splits the channels that cover the account on whether they are failing", () => {
    const failing = channel("dune", { accountIds: [A], failingSince: NOW });
    const elsewhere = channel("other", { accountIds: [B], failingSince: NOW });
    expect(channelsFor([internal, failing, elsewhere, clientA], A)).toEqual({
      posting: ["internal", "client-a"],
      notWorking: ["dune"],
    });
  });

  it("gives two empty lists when no channel covers it", () => {
    expect(channelsFor([clientA], C)).toEqual({ posting: [], notWorking: [] });
  });
});

describe("planSlackPosts", () => {
  it("sends each client only to its own channel and to the 'every' channel, in order", () => {
    expect(plan([A, B], [internal, clientA, clientB])).toEqual([
      post(A, "internal"),
      post(A, "client-a"),
      post(B, "internal"),
      post(B, "client-b"),
    ]);
  });

  it("keeps the order of the accounts and, within one, of the channels", () => {
    expect(plan([B, A], [clientA, clientB, internal])).toEqual([
      post(B, "client-b"),
      post(B, "internal"),
      post(A, "client-a"),
      post(A, "internal"),
    ]);
  });

  it("puts a new account only in the 'every' channel", () => {
    const posts = plan([A, B, C], [internal, clientA, clientB]);
    expect(posts.filter((p) => p.accountId === C)).toEqual([post(C, "internal")]);
  });

  it("puts a new account nowhere when there is no 'every' channel", () => {
    expect(plan([C], [clientA, clientB])).toEqual([]);
  });

  it("gives no post for a ticked account that is not in the active list", () => {
    expect(plan([B], [clientA])).toEqual([]);
  });

  it("gives nothing for a channel with no accounts", () => {
    expect(plan([A, B], [channel("empty")])).toEqual([]);
  });

  it("leaves out a delivered pair and keeps its siblings", () => {
    const delivered = [{ accountId: A, channel: "slack:client-a" }];
    expect(plan([A, B], [internal, clientA, clientB], delivered)).toEqual([
      post(A, "internal"),
      post(B, "internal"),
      post(B, "client-b"),
    ]);
  });

  it("is not hidden by an 'email' or 'slack' ledger row", () => {
    const delivered = [
      { accountId: A, channel: "email" },
      { accountId: A, channel: "slack" },
    ];
    expect(plan([A], [clientA], delivered)).toEqual([post(A, "client-a")]);
  });

  it("waits for a retry time in the future and keeps one that is now or past", () => {
    const at = (ms: number) =>
      channel("client-a", { accountIds: [A], retryAt: new Date(NOW.getTime() + ms) });
    expect(plan([A], [at(1)])).toEqual([]);
    expect(plan([A], [at(0)])).toEqual([post(A, "client-a")]);
    expect(plan([A], [at(-1)])).toEqual([post(A, "client-a")]);
  });

  it("keeps a failing channel that has no retry time", () => {
    const failing = channel("client-a", {
      accountIds: [A],
      failingSince: new Date("2026-06-14T00:00:00Z"),
      lastError: "http_500",
    });
    expect(plan([A], [failing])).toEqual([post(A, "client-a")]);
  });
});
