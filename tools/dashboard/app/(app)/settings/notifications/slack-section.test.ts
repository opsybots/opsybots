// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import {
  NOT_POSTED_YET,
  buildSlackView,
  type SlackAccountOption,
  type SlackChannelRow,
} from "@/lib/slack/channels-view";
import type { SlackChannel } from "@/lib/tenancy/slack-channels-repo";

vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: vi.fn() }) }));
vi.mock("./actions", () => ({
  saveSlackChannel: vi.fn(),
  removeSlackChannel: vi.fn(),
  testSlackChannel: vi.fn(),
}));

const {
  SlackSection,
  ReplaceUrlForm,
  RemoveConfirm,
  singleSaveInput,
  replaceUrlInput,
  notPostingLine,
  onlyEveryLine,
  ChannelButtons,
  problemLine,
  afterSingleSave,
} = await import("./slack-section");
const { SlackChannelForm, channelFormInput, filterAccounts, listedAccounts, shownAccounts } =
  await import("./slack-channel-form");
const { Announcement, attemptSlackAction, reachedServer } = await import("./slack-shared");

const ONE = "https://hooks.slack.com/services/example/one";

const id = (n: number) => String(n).padStart(12, "0");
const account = (n: number, label: string, status = "active") => ({
  accountId: id(n),
  label,
  status,
});
const channel = (name: string, more: Partial<SlackChannel> = {}): SlackChannel => ({
  id: `id-${name}`,
  name,
  coverage: "selected",
  accountIds: [],
  revision: 1,
  lastPostedAt: null,
  testedAt: null,
  failingSince: null,
  lastError: null,
  retryAt: null,
  ...more,
});

/** Markup with its entities read back, so copy is compared as a person reads it. */
function html(el: ReactElement): string {
  return renderToStaticMarkup(el)
    .replaceAll("&#x27;", "'")
    .replaceAll("&quot;", '"')
    .replaceAll("<!-- -->", "");
}
const section = (
  accounts: Parameters<typeof buildSlackView>[0],
  channels: SlackChannel[],
): string => html(createElement(SlackSection, { view: buildSlackView(accounts, channels) }));

const inputs = (s: string) => s.match(/<input[^>]*>/g) ?? [];
const buttons = (s: string) =>
  [...s.matchAll(/<button[^>]*>(.*?)<\/button>/g)].map((m) => m[1]!);
const urlInput = (s: string) => inputs(s).find((i) => i.includes('type="url"'))!;

function expectSafeUrlField(s: string) {
  const input = urlInput(s);
  expect(input).not.toMatch(/\sname=/);
  expect(input).toMatch(/autocomplete="off"/i);
  expect(input).toMatch(/spellcheck="false"/i);
  expect(input).toContain('value=""');
  const fieldId = input.match(/\sid="([^"]+)"/)![1];
  expect(s).toContain(`for="${fieldId}"`);
  expect(s).toMatch(/<form[^>]*novalidate/i);
}

const acme = [account(1, "Acme Retail")];

describe("one account", () => {
  it("has one field and one Save while it has no channel", () => {
    const s = section(acme, []);
    expect(inputs(s)).toHaveLength(1);
    expect(buttons(s)).toEqual(["Save"]);
    expect(s).toContain("Post Acme Retail's weekly brief to a Slack channel.");
    expect(s).toContain(
      "Anyone in the channel can read the brief. This week's posts within about 10 minutes.",
    );
    expect(s).toContain("Slack incoming webhook URL");
    expectSafeUrlField(s);
  });

  const own = (more: Partial<SlackChannel> = {}) =>
    section(acme, [channel("Acme Retail", { accountIds: [id(1)], ...more })]);

  it("shows its channel with its buttons", () => {
    const s = own();
    expect(buttons(s)).toEqual([
      "Send test message",
      "Replace URL",
      "Remove",
      "Add another channel",
    ]);
    expect(s).toContain("Accounts you connect later won't post here unless you add them.");
    expect(s).toContain("Posting Acme Retail's brief. Nothing posted yet.");
    expect(s).toContain("Not tested");
    expect(inputs(s)).toHaveLength(0);
  });

  // A channel keeps the name it was created with, and the Overview names it by that.
  it("names the channel too once the account has been renamed", () => {
    const s = section(acme, [
      channel("Old Name", { accountIds: [id(1)], lastPostedAt: new Date("2026-12-21T12:00:00Z") }),
    ]);
    expect(s).toMatch(/Posting Acme Retail's brief to the Slack channel Old Name\. Last posted [^.<]*2026\./);
    expect(section(acme, [channel("Old Name", { accountIds: [id(1)] })])).toContain(
      "Posting Acme Retail's brief to the Slack channel Old Name. Nothing posted yet.",
    );
  });

  // The channel's name is the account's label made to fit, so a long one is not a rename.
  it("does not name a channel that was cut from a long account name", () => {
    const long = "x".repeat(100);
    const s = section([account(1, long)], [channel("x".repeat(80), { accountIds: [id(1)] })]);
    expect(s).toContain(`Posting ${long}'s brief. Nothing posted yet.`);
    expect(s).not.toContain("to the Slack channel");
  });

  it("wraps a long name", () => {
    expect(own()).toMatch(/<span class="[^"]*\bmin-w-0\b[^"]*\bbreak-words\b[^"]*">Posting /);
  });

  it("says when it last posted, and why it isn't working", () => {
    const s = own({
      lastPostedAt: new Date("2026-12-21T12:00:00Z"),
      failingSince: new Date("2026-12-22T12:00:00Z"),
      lastError: "http_404",
    });
    expect(s).toMatch(/Posting Acme Retail's brief\. Last posted [^.<]*2026\./);
    expect(s).toContain("Not working");
    expect(s).toContain("Slack says this webhook no longer exists.");
  });

  it("saves a channel named after the account, covering only it", () => {
    expect(singleSaveInput({ accountId: id(1), name: "Acme Retail", active: true }, ONE)).toEqual({
      name: "Acme Retail",
      url: ONE,
      coverage: "selected",
      accountIds: [id(1)],
    });
  });

  it("can't save a blank replacement URL, which would keep the old one", () => {
    const [row] = rows([channel("Acme Retail", { accountIds: [id(1)] })]);
    const s = html(createElement(ReplaceUrlForm, { channel: row!, onDone: () => {} }));
    expect(s).toMatch(/<button[^>]*type="submit"[^>]*disabled=""[^>]*>Save</);
    expect(buttons(s)).toEqual(["Save", "Cancel"]);
    expectSafeUrlField(s);
  });

  it("replaces the URL from the channel as it was opened", () => {
    const [row] = rows([channel("Acme Retail", { accountIds: [id(1)], revision: 4 })]);
    expect(replaceUrlInput(row!, ONE)).toEqual({
      id: "id-Acme Retail",
      revision: 4,
      name: "Acme Retail",
      url: ONE,
      coverage: "selected",
      accountIds: [id(1)],
    });
  });
});

/** The rows the view builds for these channels over one account. */
function rows(channels: SlackChannel[]): SlackChannelRow[] {
  const view = buildSlackView([...acme, account(2, "Birch Logistics")], channels);
  if (view.kind !== "list") throw new Error("expected the list");
  return view.channels;
}

const fifty = Array.from({ length: 50 }, (_, i) => account(i + 1, `Client ${i + 1}`));

describe("fifty accounts", () => {
  const channels = [
    channel("MSP internal", { coverage: "every", testedAt: new Date("2026-12-21T12:00:00Z") }),
    channel("Acme Retail", { accountIds: [id(1), id(2)] }),
    channel("Dune Media", {
      accountIds: [id(3)],
      failingSince: new Date("2026-12-20T12:00:00Z"),
      lastError: "http_404",
    }),
    channel("Fir Health"),
  ];

  it("lists every channel, what it gets and how it is doing", () => {
    const s = section(fifty, channels);
    const items = [...s.matchAll(/<li[^>]*data-channel[^>]*>/g)];
    expect(items).toHaveLength(4);
    for (const text of [
      "Slack channels",
      "Add channel",
      "MSP internal",
      "Every account, and ones added later",
      "Client 1, Client 2",
      "Dune Media",
      "Fir Health",
      "No accounts",
      "Not yet",
      "Working",
      "Not working",
      "Not tested",
      "Not posting",
      "Slack says this webhook no longer exists. Make a new one in Slack, then replace the URL.",
    ]) {
      expect(s).toContain(text);
    }
    expect(buttons(s).filter((b) => b === "Send test message")).toHaveLength(4);
    expect(buttons(s).filter((b) => b === "Edit")).toHaveLength(4);
    expect(buttons(s).filter((b) => b === "Remove")).toHaveLength(4);
    // Every value is labelled, for narrow screens and screen readers.
    for (const label of ["Channel", "Gets briefs for", "Last posted", "Status"]) {
      expect(s.match(new RegExp(`<dt[^>]*>${label}</dt>`, "g"))).toHaveLength(4);
    }
    expect(inputs(s)).toHaveLength(0);
  });

  it("counts the accounts that post only to an every-account channel", () => {
    const s = section(fifty, channels);
    expect(s).toContain('47 accounts post only to an "every account" channel.');
    expect(s).toMatch(/<details[^>]*><summary[^>]*>Show them<\/summary>.*Client 50/);
    expect(s).not.toContain("posting to Slack");
  });

  it("counts the accounts left out, with their names folded away", () => {
    const s = section(fifty, [channel("Acme Retail", { accountIds: [id(1)] })]);
    expect(s).toContain(
      "49 accounts aren't posting to Slack. Add a channel for them, or edit one to include them.",
    );
    expect(s).toMatch(/<details[^>]*><summary[^>]*>Show them<\/summary>.*Client 50/);
    expect(s).not.toContain("post only to");
  });

  it("names a few left-out accounts in the line itself", () => {
    const three = [...acme, account(2, "Birch Logistics"), account(3, "Cedar Studio")];
    const s = section(three, [channel("Acme Retail", { accountIds: [id(1)] })]);
    expect(s).toContain(
      "2 accounts aren't posting to Slack: Birch Logistics, Cedar Studio. Add a channel for them, or edit one to include them.",
    );
    expect(s).not.toContain("<details");
  });

  it("words one account and ten as one and as a few", () => {
    expect(notPostingLine(["Birch Logistics"])).toBe(
      "1 account isn't posting to Slack: Birch Logistics. Add a channel for it, or edit one to include it.",
    );
    const names = (n: number) => Array.from({ length: n }, (_, i) => `N${i}`);
    expect(notPostingLine(names(10))).toContain(": N0, N1,");
    expect(notPostingLine(names(11))).toBe(
      "11 accounts aren't posting to Slack. Add a channel for them, or edit one to include them.",
    );
    expect(onlyEveryLine(1)).toBe('1 account posts only to an "every account" channel.');
    const s = section(
      [...acme, account(2, "Birch Logistics")],
      [channel("All", { coverage: "every" }), channel("Acme", { accountIds: [id(1)] })],
    );
    expect(s).toMatch(/<summary[^>]*>Show it<\/summary>/);
  });
});

describe("no channels, no accounts", () => {
  it("offers the first channel", () => {
    const s = section(fifty, []);
    expect(s).toContain(
      "No Slack channels yet. A channel can get every account's brief, or only the accounts you choose.",
    );
    expect(buttons(s)).toEqual(["Add channel"]);
    expect(s).not.toContain("posting to Slack");
  });

  it("sends the admin to connect an account", () => {
    const s = section([], []);
    expect(s).toContain(
      "Connect an AWS account first. Its weekly brief can then post to a Slack channel.",
    );
    expect(s).toContain('href="/accounts/connect"');
    expect(inputs(s)).toHaveLength(0);
    expect(buttons(s)).toHaveLength(0);
  });
});

const options: SlackAccountOption[] = [
  { accountId: "111122223333", name: "Acme Production", active: true },
  { accountId: "444455556666", name: "Acme Staging", active: false },
  { accountId: "777788889999", name: "Birch (777788889999)", active: true },
  { accountId: "123412341234", name: "Old Co", active: false },
];
const row: SlackChannelRow = {
  id: "c-1",
  revision: 3,
  name: "Acme Retail",
  coverage: "selected",
  accountIds: ["111122223333", "444455556666"],
  getsBriefsFor: "",
  lastPosted: NOT_POSTED_YET,
  status: "not-tested",
  problem: null,
};
const form = (c: SlackChannelRow | null, accounts = options) =>
  html(createElement(SlackChannelForm, { accounts, channel: c, onDone: () => {} }));
const radios = (s: string) => inputs(s).filter((i) => i.includes('type="radio"'));
const boxes = (s: string) => inputs(s).filter((i) => i.includes('type="checkbox"'));

describe("the channel form", () => {
  it("starts on only the chosen accounts, with nothing ticked, when adding", () => {
    const s = form(null);
    expect(radios(s)[0]).toContain('checked=""');
    expect(radios(s)[1]).not.toContain("checked");
    expect(s).toContain("Gets briefs for");
    expect(s).toContain("Only these accounts");
    expect(s).toContain("Every account, including ones you connect later");
    expect(s).toContain("For a channel only your own team reads.");
    expect(s).toContain(
      "Anyone in the channel can read its briefs. This week's brief for each account you add posts within about 10 minutes.",
    );
    expect(s).toContain("0 chosen");
    expect(boxes(s)).toHaveLength(2);
    expect(s).not.toContain("Saved. Leave empty to keep it.");
    expectSafeUrlField(s);
    expect(buttons(s)).toEqual(["Save", "Cancel"]);
  });

  it("never shows the saved URL, and says it is kept, when editing", () => {
    const s = form(row);
    expectSafeUrlField(s);
    expect(s).toContain("Saved. Leave empty to keep it.");
    expect(s).toContain('value="Acme Retail"');
    expect(s).toContain("2 chosen");
  });

  it("keeps a ticked account that isn't connected, and says so", () => {
    const s = form(row);
    expect(boxes(s)).toHaveLength(3);
    expect(boxes(s).filter((b) => b.includes('checked=""'))).toHaveLength(2);
    expect(s.match(/not connected/g)).toHaveLength(1);
    expect(s).not.toContain("Old Co");
  });

  it("shows each ID once", () => {
    const s = form(null);
    expect(s).toContain("111122223333");
    expect(s.match(/777788889999/g)).toHaveLength(1);
  });

  it("offers a filter only above eight accounts", () => {
    const many = (n: number) =>
      Array.from({ length: n }, (_, i) => ({ accountId: id(i), name: `N${i}`, active: true }));
    expect(form(null, many(8))).not.toContain("Search accounts");
    expect(form(null, many(9))).toContain("Search accounts");
  });

  it("filters by name or ID", () => {
    expect(filterAccounts(options, " staging ").map((a) => a.name)).toEqual(["Acme Staging"]);
    expect(filterAccounts(options, "1111222").map((a) => a.name)).toEqual(["Acme Production"]);
    expect(filterAccounts(options, "")).toEqual(options);
  });

  it("takes an ID with dashes or spaces", () => {
    for (const query of ["1111-2222-3333", "1111 2222", "2222-33"]) {
      expect(filterAccounts(options, query).map((a) => a.name)).toEqual(["Acme Production"]);
    }
    expect(filterAccounts(options, "-")).toEqual([]);
  });

  it("filters only while the search box is shown", () => {
    const many = (n: number) =>
      Array.from({ length: n }, (_, i) => ({ accountId: id(i), name: `N${i}`, active: true }));
    expect(shownAccounts(many(9), "N1")).toHaveLength(1);
    expect(shownAccounts(many(8), "N1")).toHaveLength(8);
  });

  it("lists the accounts the channel had first, each group in the view's order", () => {
    const view = [
      { accountId: id(1), name: "Ash", active: true },
      { accountId: id(2), name: "Birch", active: true },
      { accountId: id(3), name: "Cedar", active: false },
      { accountId: id(4), name: "Elm", active: true },
      { accountId: id(5), name: "Fir", active: false },
    ];
    const names = (had: string[]) => listedAccounts(view, had).map((a) => a.name);
    expect(names([id(4), id(3)])).toEqual(["Cedar", "Elm", "Ash", "Birch"]);
    expect(names([])).toEqual(["Ash", "Birch", "Elm"]);
    const s = form({ ...row, accountIds: [id(4)] }, view);
    expect(s.indexOf("Elm")).toBeLessThan(s.indexOf("Ash"));
  });

  it("says there is nothing to choose, rather than nothing matches", () => {
    const s = form(null, []);
    expect(s).toContain("No connected accounts yet.");
    expect(s).not.toContain("No accounts match.");
  });

  it("puts focus on its first field", () => {
    expect(inputs(form(null))[0]).toMatch(/autofocus=""/i);
    expect(form(row).match(/autofocus/gi)).toHaveLength(1);
    const [r] = rows([channel("Acme Retail", { accountIds: [id(1)] })]);
    const replace = html(createElement(ReplaceUrlForm, { channel: r!, onDone: () => {} }));
    expect(urlInput(replace)).toMatch(/autofocus=""/i);
    expect(section(acme, [])).not.toMatch(/autofocus/i);
  });

  const fields = { name: "Acme", url: "", ticked: new Set(["111122223333"]) };

  it("sends no ticks with every account", () => {
    expect(
      channelFormInput(null, options, { ...fields, url: ONE, coverage: "every" }),
    ).toEqual({ name: "Acme", url: ONE, coverage: "every", accountIds: [] });
  });

  it("sends the opened revision, the ticks, and no URL when it is left empty", () => {
    expect(channelFormInput(row, options, { ...fields, coverage: "selected" })).toEqual({
      id: "c-1",
      revision: 3,
      name: "Acme",
      coverage: "selected",
      accountIds: ["111122223333"],
    });
  });

  it("never sends a tick for an account it doesn't list", () => {
    const ticked = new Set(["111122223333", "999999999999"]);
    expect(
      channelFormInput(null, options, { ...fields, ticked, coverage: "selected" }).accountIds,
    ).toEqual(["111122223333"]);
  });
});

describe("actions and their results", () => {
  it("asks before removing a channel", () => {
    const s = html(
      createElement(RemoveConfirm, {
        name: "Dune Media",
        disabled: false,
        onConfirm: () => {},
        onCancel: () => {},
      }),
    );
    expect(s).toContain('Stop posting to "Dune Media" and delete its webhook URL?');
    expect(buttons(s)).toEqual(["Remove channel", "Cancel"]);
    // The question can take focus.
    expect(s).toMatch(/<p[^>]*tabindex="-1"[^>]*>Stop posting/i);
  });

  it("announces a success as a status and a refusal as an alert", () => {
    const show = (result: { ok: boolean; message?: string } | null) =>
      html(createElement(Announcement, { result }));
    expect(show({ ok: true, message: "Sent." })).toMatch(/role="status"[^>]*>Sent\./);
    expect(show({ ok: true, message: "Sent." })).not.toContain('role="alert"');
    expect(show({ ok: false, message: "No." })).toMatch(/role="alert"[^>]*>No\./);
  });

  const channelButtons = (open: { what: "edit" | "remove"; id: string } | null) =>
    html(
      createElement(ChannelButtons, {
        channel: row,
        editLabel: "Edit",
        open,
        setOpen: () => {},
      }),
    );

  it("shows none of a channel's buttons while its edit form is open", () => {
    expect(buttons(channelButtons(null))).toEqual(["Send test message", "Edit", "Remove"]);
    expect(buttons(channelButtons({ what: "edit", id: "c-1" }))).toEqual([]);
    expect(buttons(channelButtons({ what: "edit", id: "c-2" }))).toHaveLength(3);
    expect(channelButtons(null)).not.toContain("aria-expanded");
  });

  it("shows a failed test's sentence once, and the problem line again afterwards", () => {
    const problem = "Slack didn't answer. We'll try again.";
    expect(problemLine(problem, { ok: false, message: problem })).toBeNull();
    expect(problemLine(problem, null)).toBe(problem);
    expect(problemLine(problem, { ok: false, message: "Slack is busy." })).toBe(problem);
  });

  it("keeps one status line under the heading, in every view", () => {
    for (const s of [section([], []), section(acme, []), section(fifty, [])]) {
      expect(s).toMatch(/<h3[^>]*tabindex="-1"[^>]*>Slack( channels)?<\/h3>/i);
      expect(s).toMatch(/<\/h3>(<button[^>]*>Add channel<\/button>)?<\/div><p role="status"/);
    }
  });

  it("gives an empty status line no space, without hiding it from a screen reader", () => {
    const empty = html(createElement(Announcement, { result: null }));
    expect(empty).toBe('<p role="status" class="sr-only"></p>');
    expect(html(createElement(Announcement, { result: { ok: true, message: "Sent." } }))).not.toContain(
      "sr-only",
    );
  });

  it("lets the page refresh only after an answer from the server", () => {
    expect(reachedServer({ ok: true })).toBe(true);
    expect(reachedServer({ ok: false, message: "No." })).toBe(true);
    expect(reachedServer({ ok: false, threw: true, message: "No." })).toBe(false);
    expect(reachedServer(null)).toBe(false);
  });

  it("refreshes the one-field form after any answer from the server, saved or not", () => {
    const after = (r: Parameters<typeof afterSingleSave>[0]) => {
      const calls = { saved: vi.fn(), refresh: vi.fn() };
      afterSingleSave(r, calls);
      return [calls.saved.mock.calls.length, calls.refresh.mock.calls.length];
    };
    expect(after({ ok: true })).toEqual([1, 1]);
    // A save that threw may have gone through, so the refusal that follows has to show it.
    expect(after({ ok: false, message: "No." })).toEqual([0, 1]);
    expect(after({ ok: false, threw: true, message: "No." })).toEqual([0, 0]);
  });

  it("turns a thrown action into a message", async () => {
    await expect(
      attemptSlackAction(async () => {
        throw new Error(ONE);
      }),
    ).resolves.toEqual({ ok: false, threw: true, message: "That didn't work. Try again." });
    await expect(attemptSlackAction(async () => ({ ok: true }))).resolves.toEqual({ ok: true });
  });
});
