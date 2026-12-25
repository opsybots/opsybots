// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

// The caller's role decides which role-gated cards render; admin (the default) sees every card.
const h = vi.hoisted(() => ({ role: "admin" as "admin" | "editor" | "viewer" }));
const RANK = { viewer: 0, editor: 1, admin: 2 } as const;
vi.mock("@/lib/auth/rbac", () => ({
  hasRole: async (min: keyof typeof RANK) => RANK[h.role] >= RANK[min],
}));

const { default: SettingsPage } = await import("./page");

async function render(): Promise<string> {
  return renderToStaticMarkup(await SettingsPage());
}

beforeEach(() => {
  h.role = "admin";
});

describe("/settings", () => {
  it("has no Billing card", async () => {
    const html = await render();
    expect(html).not.toContain('href="/billing"');
    expect(html).not.toContain("Subscription, payment method, and invoices.");
  });

  it("describes the cards as they work on an install", async () => {
    const html = await render();
    expect(html).toContain("Add members and manage their roles.");
    expect(html).toContain("Your workspace name.");
    expect(html).toContain("Documentation, and how to reach OpsyBots support.");
    expect(html).toContain("Manage connected accounts, your team, updates, and sign-in security.");
    expect(html).not.toContain("Invite members");
    expect(html).not.toContain("leaving this workspace");
    expect(html).not.toContain("billing");
  });

  it("has no License card, and never says license", async () => {
    const html = await render();
    expect(html).not.toContain("/settings/license");
    expect(html.toLowerCase()).not.toContain("license");
  });

  it("shows admins an Updates card, and nobody else", async () => {
    const html = await render();
    expect(html).toContain('href="/settings/updates"');
    expect(html).toContain("Updates</div>");
    expect(html).toContain("Keep OpsyBots up to date.");

    for (const role of ["editor", "viewer"] as const) {
      h.role = role;
      const other = await render();
      expect(other).not.toContain('href="/settings/updates"');
      expect(other).not.toContain("Keep OpsyBots up to date.");
      // The cards every role sees are still there.
      expect(other).toContain('href="/settings/agent-access"');
    }
  });

  it("shows every role an Agent access card", async () => {
    for (const role of ["admin", "editor", "viewer"] as const) {
      h.role = role;
      const html = await render();
      expect(html).toContain('href="/settings/agent-access"');
      expect(html).toContain("Agent access</div>");
      expect(html).toContain("Connect your own AI agent to read your findings.");
    }
  });
});
