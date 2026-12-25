// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("next/navigation", () => ({ useRouter: () => ({}) }));
vi.mock("../actions", () => ({ startTeardown: vi.fn(), confirmTeardown: vi.fn(), cancelTeardown: vi.fn() }));

import { TeardownPanel } from "./teardown";

const render = (slackChannelsLeft: string[], tearingDown = false, slackChannelsTicked: string[] = []) =>
  renderToStaticMarkup(
    createElement(TeardownPanel, {
      accountId: "111122223333",
      tearingDown,
      slackChannelsLeft,
      slackChannelsTicked,
    }),
  );

/** The visible words, so the link inside the sentence does not split it. */
const text = (html: string) => html.replace(/<[^>]+>/g, "");

describe("TeardownPanel: Slack channels about to be left with no accounts", () => {
  it.each([false, true])("names one, before and during a teardown (%s)", (tearingDown) => {
    const html = render(["Acme Retail"], tearingDown);
    expect(text(html)).toContain(
      "The Slack channel Acme Retail will have no accounts left. Remove it under Settings, Notifications if you no longer need it.",
    );
    expect(html).toMatch(/<a [^>]*href="\/settings\/notifications"[^>]*>Settings, Notifications<\/a>/);
  });

  it("names several", () => {
    expect(text(render(["Acme Retail", "Acme Alerts"]))).toContain(
      "The Slack channels Acme Retail and Acme Alerts will have no accounts left. Remove them under Settings, Notifications if you no longer need them.",
    );
    expect(text(render(["A", "B", "C"]))).toContain("The Slack channels A, B and C will have");
  });

  it("says nothing when there is none", () => {
    const html = render([]);
    expect(html).not.toContain("Slack");
    expect(html).not.toContain("/settings/notifications");
  });
});

// Removing the account takes its ticks with it, so connecting it again does not bring them back.
describe("TeardownPanel: Slack channels that tick this account", () => {
  const AGAIN = "If you connect this account again, its weekly brief won't post to the Slack";
  const words = (html: string) => text(html).replaceAll("&#x27;", "'");

  it("says both sentences when only this account is ticked", () => {
    expect(words(render(["Acme Retail"], false, ["Acme Retail"]))).toContain(
      `if you no longer need it. ${AGAIN} channel Acme Retail until you add it back.`,
    );
  });

  it("says only the second for a shared channel", () => {
    const html = render([], false, ["Acme Retail", "Shared"]);
    expect(words(html)).toContain(`${AGAIN} channels Acme Retail and Shared until you add it back.`);
    expect(html).not.toContain("will have no accounts");
    expect(html).not.toContain("/settings/notifications");
    expect(html).toMatch(/<p class="[^"]*\bbreak-words\b/);
  });

  it("says neither when no channel ticks it", () => {
    expect(render([], false, [])).not.toContain("Slack");
  });
});
