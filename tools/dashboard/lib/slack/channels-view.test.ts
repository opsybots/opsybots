// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { formatDate } from "@/lib/format";
import type { SlackChannel } from "@/lib/tenancy/slack-channels-repo";
import { buildSlackView, slackChannelNameFor, type SlackView, NOT_POSTED_YET } from "./channels-view";
import { slackErrorSentence } from "./errors";

/** A made-up 12-digit account ID. */
const id = (n: number) => String(n).padStart(12, "0");

const account = (n: number, label: string, status = "active") => ({
  accountId: id(n),
  label,
  status,
});

const channel = (over: Partial<SlackChannel> = {}): SlackChannel => ({
  id: "c1",
  name: "Ops",
  coverage: "selected",
  accountIds: [],
  revision: 1,
  lastPostedAt: null,
  testedAt: null,
  failingSince: null,
  lastError: null,
  retryAt: null,
  ...over,
});

const every = (over: Partial<SlackChannel> = {}) =>
  channel({ id: "all", name: "Internal", coverage: "every", ...over });

const listed = (view: SlackView) => {
  if (view.kind !== "list") throw new Error(`expected a list, got ${view.kind}`);
  return view;
};

const WHEN = new Date("2026-12-14T12:00:00Z");

describe("buildSlackView kind", () => {
  it("is no-accounts with no active account and no channel", () => {
    expect(buildSlackView([], [])).toEqual({ kind: "no-accounts" });
    expect(buildSlackView([account(1, "Acme", "disabled")], [])).toEqual({ kind: "no-accounts" });
  });

  it("lists a channel when no account is active, so it is not hidden", () => {
    expect(buildSlackView([], [channel()])).toEqual({
      kind: "list",
      accounts: [],
      channels: [
        {
          id: "c1",
          revision: 1,
          name: "Ops",
          coverage: "selected",
          accountIds: [],
          getsBriefsFor: "No accounts",
          lastPosted: "Not yet",
          status: "not-posting",
          problem: null,
        },
      ],
      notPosting: [],
      onlyEvery: [],
    });
  });

  it("is single with one active account and no channel", () => {
    expect(buildSlackView([account(1, "Acme"), account(2, "Birch", "disabled")], [])).toEqual({
      kind: "single",
      account: { accountId: id(1), name: "Acme", active: true },
      channel: null,
    });
  });

  it("is single with one active account and one channel covering only it", () => {
    const view = buildSlackView(
      [account(1, "Acme")],
      [channel({ accountIds: [id(1)], revision: 4, testedAt: WHEN })],
    );
    expect(view).toEqual({
      kind: "single",
      account: { accountId: id(1), name: "Acme", active: true },
      channel: {
        id: "c1",
        revision: 4,
        name: "Ops",
        coverage: "selected",
        accountIds: [id(1)],
        getsBriefsFor: "Acme",
        lastPosted: "Not yet",
        status: "working",
        problem: null,
      },
    });
  });

  it.each([
    ["an every channel", [every()]],
    ["two channels", [channel({ accountIds: [id(1)] }), channel({ id: "c2", accountIds: [id(1)] })]],
    ["a channel with no ticks", [channel()]],
    ["a channel also ticking another account", [channel({ accountIds: [id(1), id(2)] })]],
    ["a channel ticking only another account", [channel({ accountIds: [id(2)] })]],
  ])("is a list with one active account and %s", (_, channels) => {
    expect(buildSlackView([account(1, "Acme")], channels).kind).toBe("list");
  });

  it("is a list with two active accounts and no channel", () => {
    expect(buildSlackView([account(1, "Acme"), account(2, "Birch")], []).kind).toBe("list");
  });
});

describe("buildSlackView accounts and channels", () => {
  it("sorts names ignoring case with numbers in number order, then by ID", () => {
    const view = listed(
      buildSlackView(
        [
          account(1, "site 10"),
          account(2, "Site 9"),
          account(3, "birch"),
          account(4, "Acme"),
          account(5, "  "),
        ],
        [],
      ),
    );
    expect(view.accounts.map((a) => a.name)).toEqual([id(5), "Acme", "birch", "Site 9", "site 10"]);
  });

  it("trims a label and names a blank one by its ID", () => {
    const view = listed(buildSlackView([account(1, "  Acme  "), account(2, "")], []));
    expect(view.accounts).toEqual([
      { accountId: id(2), name: id(2), active: true },
      { accountId: id(1), name: "Acme", active: true },
    ]);
  });

  it("keeps channels in the order given", () => {
    const view = listed(
      buildSlackView(
        [account(1, "Acme")],
        [channel({ id: "z", name: "Zed" }), every({ id: "a", name: "Aye" })],
      ),
    );
    expect(view.channels.map((c) => c.id)).toEqual(["z", "a"]);
  });

  it("lists a ticked inactive account as not active, and no unticked one", () => {
    const view = listed(
      buildSlackView(
        [
          account(1, "Acme"),
          account(2, "Acme Retail", "disabled"),
          account(3, "Cedar", "disabled"),
        ],
        [channel({ accountIds: [id(1), id(2)] })],
      ),
    );
    expect(view.accounts).toEqual([
      { accountId: id(1), name: "Acme", active: true },
      { accountId: id(2), name: "Acme Retail", active: false },
    ]);
    expect(view.channels[0]!.getsBriefsFor).toBe("Acme, Acme Retail (not connected)");
  });

  it("shows a ticked ID that no account has, as its ID and not active", () => {
    const view = listed(
      buildSlackView([account(1, "Acme")], [channel({ accountIds: [id(1), id(7)] })]),
    );
    expect(view.accounts).toEqual([
      { accountId: id(7), name: id(7), active: false },
      { accountId: id(1), name: "Acme", active: true },
    ]);
    expect(view.channels[0]!.getsBriefsFor).toBe(`${id(7)} (not connected), Acme`);
  });

  it("names accounts that share a name with their IDs, everywhere", () => {
    const view = listed(
      buildSlackView(
        [
          account(1, "Production"),
          account(2, " production "),
          account(3, "Production"),
          account(4, "Production"),
        ],
        [channel({ accountIds: [id(2), id(1)] }), every()],
      ),
    );
    const one = `Production (${id(1)})`;
    const two = `production (${id(2)})`;
    const three = `Production (${id(3)})`;
    const four = `Production (${id(4)})`;
    expect(view.accounts.map((a) => a.name)).toEqual([one, two, three, four]);
    expect(view.channels[0]!.getsBriefsFor).toBe(`${one}, ${two}`);
    expect(view.onlyEvery).toEqual([three, four]);
    const uncovered = listed(
      buildSlackView([account(3, "Ops"), account(4, "ops")], [channel()]),
    );
    expect(uncovered.notPosting).toEqual([`Ops (${id(3)})`, `ops (${id(4)})`]);
  });

  it("does not count an account it does not list as sharing a name", () => {
    expect(
      buildSlackView([account(1, "Production"), account(2, "Production", "disabled")], []),
    ).toEqual({
      kind: "single",
      account: { accountId: id(1), name: "Production", active: true },
      channel: null,
    });
  });
});

describe("buildSlackView getsBriefsFor", () => {
  const labels = ["Acme", "Birch", "Cedar", "Dune", "Elm"];
  const fifty = Array.from({ length: 50 }, (_, i) => account(i + 1, labels[i] ?? `Fir ${i + 1}`));
  const gets = (over: Partial<SlackChannel>) =>
    listed(buildSlackView(fifty, [channel(over)])).channels[0]!.getsBriefsFor;

  it("names up to three accounts, in name order", () => {
    expect(gets({ accountIds: [id(3), id(1), id(2)] })).toBe("Acme, Birch, Cedar");
  });

  it("names three and counts the rest", () => {
    expect(gets({ accountIds: [id(5), id(4), id(3), id(2), id(1)] })).toBe(
      "Acme, Birch, Cedar and 2 more",
    );
    expect(gets({ accountIds: fifty.map((a) => a.accountId) })).toBe(
      "Acme, Birch, Cedar and 47 more",
    );
  });

  it("says when a channel gets every account, or none", () => {
    expect(gets({ coverage: "every" })).toBe("Every account, and ones added later");
    expect(gets({ accountIds: [] })).toBe("No accounts");
  });
});

describe("buildSlackView status", () => {
  const row = (over: Partial<SlackChannel>, accounts = [account(1, "Acme")]) =>
    listed(buildSlackView(accounts, [channel({ accountIds: [id(1)], ...over }), every()]))
      .channels[0]!;
  const failing = { failingSince: WHEN, lastError: "no_service" };

  it("is not-posting when the channel covers no active account, whatever else is true", () => {
    const r = row({ ...failing, testedAt: WHEN }, [account(1, "Acme", "disabled")]);
    expect([r.status, r.problem]).toEqual(["not-posting", null]);
  });

  it("is not-posting for an every channel while no account is active", () => {
    const view = listed(buildSlackView([], [every({ testedAt: WHEN })]));
    expect(view.channels[0]!.status).toBe("not-posting");
  });

  it("is not-working with the sentence while failing, even if tested", () => {
    const r = row({ ...failing, testedAt: WHEN });
    expect([r.status, r.problem]).toEqual(["not-working", slackErrorSentence("no_service")]);
  });

  it("is working once tested", () => {
    const r = row({ testedAt: WHEN, lastError: "no_service" });
    expect([r.status, r.problem]).toEqual(["working", null]);
  });

  it("is not-tested otherwise, also with a last post from a replaced URL", () => {
    const r = row({ lastPostedAt: WHEN });
    expect([r.status, r.problem]).toEqual(["not-tested", null]);
    expect(r.lastPosted).toBe(formatDate(WHEN));
  });

  it("says Not yet when nothing was posted", () => {
    expect(row({}).lastPosted).toBe("Not yet");
    expect(row({}).lastPosted).toBe(NOT_POSTED_YET);
  });
});

describe("buildSlackView notPosting and onlyEvery", () => {
  const accounts = [
    account(3, "Cedar"),
    account(1, "Acme"),
    account(2, "Birch"),
    account(4, "Dune", "disabled"),
  ];
  const view = (channels: SlackChannel[]) => listed(buildSlackView(accounts, channels));

  it("names the active accounts no channel covers", () => {
    const v = view([channel({ accountIds: [id(1)] })]);
    expect(v.notPosting).toEqual(["Birch", "Cedar"]);
    expect(v.onlyEvery).toEqual([]);
  });

  it("counts a failing channel as covering its accounts", () => {
    const v = view([channel({ accountIds: [id(1)], failingSince: WHEN })]);
    expect(v.notPosting).toEqual(["Birch", "Cedar"]);
  });

  it("is empty while there are no channels", () => {
    const v = view([]);
    expect([v.notPosting, v.onlyEvery]).toEqual([[], []]);
  });

  it("names the active accounts only an every channel covers", () => {
    const v = view([every(), channel({ accountIds: [id(1), id(4)] })]);
    expect(v.onlyEvery).toEqual(["Birch", "Cedar"]);
    expect(v.notPosting).toEqual([]);
  });

  it("leaves onlyEvery empty when no channel is for only some accounts", () => {
    expect(view([every()]).onlyEvery).toEqual([]);
  });
});

describe("slackChannelNameFor", () => {
  it("cuts a long account label to 80 characters and trims it", () => {
    expect(slackChannelNameFor("x".repeat(100))).toBe("x".repeat(80));
    expect(slackChannelNameFor(`  ${"x".repeat(79)} ${"y".repeat(20)}`)).toBe("x".repeat(79));
    expect(slackChannelNameFor("\u{1F600}".repeat(100))).toBe("\u{1F600}".repeat(80));
    expect(slackChannelNameFor(" Acme ")).toBe("Acme");
  });

  it("turns each run of control characters into one space before it trims and cuts", () => {
    expect(slackChannelNameFor("Acme\tRetail")).toBe("Acme Retail");
    expect(slackChannelNameFor("\u0000Acme\r\n\u001fRetail\u007f")).toBe("Acme Retail");
    expect(slackChannelNameFor(`${"x".repeat(79)}\t\ty`)).toBe("x".repeat(79));
  });
});
