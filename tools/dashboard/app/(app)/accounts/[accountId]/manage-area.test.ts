// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { existsSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

// The panels beside the update line are client components that reach the server actions (and with
// them the tenancy database); none of them is what this file is about, so each renders nothing.
vi.mock("./rename-form", () => ({ RenameForm: () => null }));
// The three panels a stack-managed account must not show render a marker, so their absence is checkable.
vi.mock("./reconfigure", () => ({ ReconfigurePanel: () => "RECONFIGURE-PANEL" }));
vi.mock("./disconnect", () => ({ DisconnectPanel: () => "DISCONNECT-PANEL" }));
vi.mock("./teardown", () => ({
  TeardownPanel: (p: { slackChannelsLeft: string[]; slackChannelsTicked: string[] }) =>
    `TEARDOWN-PANEL ${p.slackChannelsLeft.join("|")} TICKED ${p.slackChannelsTicked.join("|")}`,
}));

import { ManageArea } from "./manage-area";
import { STACK_MANAGED_NOTE } from "@/lib/onboarding/stack-managed";

function render(over: Partial<Parameters<typeof ManageArea>[0]> = {}): string {
  return renderToStaticMarkup(
    createElement(ManageArea, {
      accountId: "111122223333",
      label: "Production",
      isAdmin: true,
      status: "active",
      knownBehind: true,
      deployedConfig: null,
      initialLinks: null,
      stackManaged: null,
      slackChannelsLeft: [],
      slackChannelsTicked: [],
      ...over,
    }),
  );
}

/**
 * The account page's Manage area (check-in and updates spec 4.7): an account that is behind the
 * dashboard's version is part of the one update, whose steps live on Settings, Updates, so the page
 * says so in one line and links there instead of carrying a second copy of the steps.
 */
describe("ManageArea: an account behind the dashboard's version", () => {
  it("says the account is part of the update and links to Settings, Updates", () => {
    const html = render();
    expect(html).toContain("This account is part of updating OpsyBots.");
    expect(html).toContain('href="/settings/updates"');
    expect(html).toContain(">Go to Settings, Updates</a>");
  });

  it("names no version: the notice and Settings, Updates name the target, which may be newer", () => {
    // The running version here would contradict them whenever a newer target exists.
    const html = render();
    expect(html).not.toMatch(/updating OpsyBots to/);
    expect(html).not.toMatch(/v\d+\.\d+\.\d+/);
  });

  it("no longer offers its own upgrade steps", () => {
    const html = render();
    expect(html).not.toContain("Upgrade available");
    expect(html).not.toContain("Show upgrade steps");
    expect(existsSync(new URL("./upgrade.tsx", import.meta.url))).toBe(false);
  });

  it("says nothing about an update unless an agent is known to be behind", () => {
    const html = render({ knownBehind: false });
    expect(html).not.toContain("part of updating");
    expect(html).not.toContain("/settings/updates");
  });

  it("hands the teardown panel the channels left without accounts, and those that tick this one", () => {
    const html = render({ slackChannelsLeft: ["Acme Retail"], slackChannelsTicked: ["Acme Retail", "Shared"] });
    expect(html).toContain("TEARDOWN-PANEL Acme Retail TICKED Acme Retail|Shared");
  });

  it("renders nothing for anyone but an admin", () => {
    expect(render({ isAdmin: false })).toBe("");
  });
});

const CONFIG = { agents: ["cost-watchdog"] } as unknown as Parameters<typeof ManageArea>[0]["deployedConfig"];
const STACK_URL = "https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/stackinfo?stackId=x";

describe("ManageArea: an account the dashboard's own stack manages", () => {
  it("a managed account shows the note and the stack link, and no reconfigure, disconnect or teardown", () => {
    const html = render({ stackManaged: { consoleUrl: STACK_URL }, deployedConfig: CONFIG });
    expect(html).toContain(STACK_MANAGED_NOTE.replaceAll("'", "&#x27;"));
    expect(html).toContain(">Open in AWS</a>");
    expect(html).toContain(`href="${STACK_URL.replace(/&/g, "&amp;")}"`);
    expect(html).not.toContain("RECONFIGURE-PANEL");
    expect(html).not.toContain("DISCONNECT-PANEL");
    expect(html).not.toContain("TEARDOWN-PANEL");
    expect(html).not.toContain("Danger zone");
  });

  it("a managed account with no console URL shows the note, no link, and no reconfigure, disconnect or teardown", () => {
    const html = render({ stackManaged: { consoleUrl: null }, deployedConfig: CONFIG });
    expect(html).toContain(STACK_MANAGED_NOTE.replaceAll("'", "&#x27;"));
    expect(html).not.toContain("Open in AWS");
    expect(html).not.toContain("RECONFIGURE-PANEL");
    expect(html).not.toContain("DISCONNECT-PANEL");
    expect(html).not.toContain("TEARDOWN-PANEL");
  });

  it("keeps Rename and the known-behind line", () => {
    const html = render({ stackManaged: { consoleUrl: STACK_URL } });
    expect(html).toContain('href="/settings/updates"');
  });

  it("an unmanaged account is unchanged", () => {
    const html = render({ deployedConfig: CONFIG });
    expect(html).toContain("RECONFIGURE-PANEL");
    expect(html).toContain("DISCONNECT-PANEL");
    expect(html).toContain("TEARDOWN-PANEL");
    expect(html).toContain("Danger zone");
    expect(html).not.toContain("Open in AWS");
  });
});
