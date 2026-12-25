// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { OPS_EVENTS } from "@/lib/observability/ops-event";
import type { SlackChannel } from "@/lib/tenancy/slack-channels-repo";

const h = vi.hoisted(() => ({
  role: "admin" as "admin" | "editor" | "viewer",
  resolveTenant: vi.fn(),
  list: vi.fn(),
  listSummariesForTenant: vi.fn(),
}));

const RANK = { viewer: 0, editor: 1, admin: 2 } as const;
vi.mock("@/lib/auth/rbac", () => ({
  CAPABILITIES: { read: "viewer", suppress: "editor", administer: "admin" },
  hasRole: async (min: keyof typeof RANK) => RANK[h.role] >= RANK[min],
}));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: h.resolveTenant }));
vi.mock("@/lib/tenancy/slack-channels-repo", () => ({ getSlackChannelsRepo: () => ({ list: h.list }) }));
// Only the no-decrypt list exists, so reaching for one that decrypts fails the render.
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ listSummariesForTenant: h.listSummariesForTenant }),
}));

import { SlackNotice, slackNoticeText } from "./slack-notice";

const NOW = new Date("2026-12-23T12:00:00Z");
const PROD = "210987654321";
const STAGING = "333344445555";

const minutesAgo = (n: number) => new Date(NOW.getTime() - n * 60_000);
const channel = (over: Partial<SlackChannel> = {}): SlackChannel => ({
  id: "c-1",
  name: "Dune Media",
  coverage: "selected",
  accountIds: [PROD],
  revision: 1,
  lastPostedAt: null,
  testedAt: null,
  failingSince: minutesAgo(60),
  lastError: "channel_not_found",
  retryAt: null,
  ...over,
});
const account = (accountId: string, status = "active") => ({ accountId, label: accountId, status });

const ONE = 'The Slack channel "Dune Media" isn\'t working.';

describe("slackNoticeText", () => {
  const text = (channels: SlackChannel[], active = [PROD]) => slackNoticeText(channels, active, NOW);

  it("waits until a channel has been failing for an hour", () => {
    expect(text([channel({ failingSince: minutesAgo(59) })])).toBeNull();
    expect(text([channel({ failingSince: minutesAgo(60) })])).toBe(ONE);
  });

  it("says nothing about a channel that is not failing", () => {
    expect(text([channel({ failingSince: null })])).toBeNull();
    expect(text([])).toBeNull();
  });

  it("counts several instead of naming them", () => {
    expect(text([channel(), channel({ id: "c-2", name: "Acme", coverage: "every", accountIds: [] })])).toBe(
      "2 Slack channels aren't working.",
    );
  });

  // Settings calls each of these "Not posting", so the Overview must not call it broken.
  it("never counts a channel that covers no active account", () => {
    expect(text([channel({ accountIds: [] })])).toBeNull();
    expect(text([channel({ accountIds: [STAGING] })])).toBeNull();
    expect(text([channel({ coverage: "every", accountIds: [] })], [])).toBeNull();
    expect(text([channel(), channel({ id: "c-2", accountIds: [] })])).toBe(ONE);
  });
});

async function render(): Promise<string> {
  const el = await SlackNotice();
  return el ? renderToStaticMarkup(el) : "";
}

describe("SlackNotice", () => {
  beforeEach(() => {
    vi.useFakeTimers({ now: NOW });
    h.role = "admin";
    h.resolveTenant.mockReset().mockResolvedValue({ tenantId: "t-1", scope: { kind: "accounts", accountIds: [] } });
    h.list.mockReset().mockResolvedValue([channel()]);
    h.listSummariesForTenant.mockReset().mockResolvedValue([account(PROD), account(STAGING, "disabled")]);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("names one broken channel and links to Settings, Notifications", async () => {
    const html = await render();
    expect(html).toContain("The Slack channel &quot;Dune Media&quot; isn&#x27;t working.");
    expect(html).toContain('href="/settings/notifications"');
    expect(html).toContain(">Check it in Settings</a>");
    expect(html).toContain("bg-status-attention/10");
  });

  it("says them for several", async () => {
    h.list.mockResolvedValue([channel(), channel({ id: "c-2", name: "Acme" })]);
    const html = await render();
    expect(html).toContain("2 Slack channels aren&#x27;t working.");
    expect(html).toContain(">Check them in Settings</a>");
  });

  // As the settings page does: admins only, so the viewer's own scope never narrows it.
  it("lists every account of the tenant", async () => {
    await render();
    expect(h.list).toHaveBeenCalledWith("t-1");
    expect(h.listSummariesForTenant).toHaveBeenCalledWith("t-1", { kind: "all" });
  });

  it.each(["disabled", "disconnecting", "tearing_down"])(
    "renders nothing when the only account it covers is %s",
    async (status) => {
      h.list.mockResolvedValue([channel({ accountIds: [STAGING] })]);
      h.listSummariesForTenant.mockResolvedValue([account(PROD), account(STAGING, status)]);
      expect(await render()).toBe("");
    },
  );

  it("wraps a long name", async () => {
    expect(await render()).toMatch(/class="[^"]*\bbreak-words\b/);
  });

  it("reads no accounts until a channel has been failing for an hour", async () => {
    h.list.mockResolvedValue([channel({ failingSince: null }), channel({ failingSince: minutesAgo(59) })]);
    expect(await render()).toBe("");
    expect(h.listSummariesForTenant).not.toHaveBeenCalled();
  });

  it("renders nothing for an editor or a viewer, and reads nothing for them", async () => {
    for (const role of ["editor", "viewer"] as const) {
      h.role = role;
      expect(await render()).toBe("");
    }
    expect(h.list).not.toHaveBeenCalled();
    expect(h.listSummariesForTenant).not.toHaveBeenCalled();
  });

  it("a failed read renders nothing and logs the error NAME only", async () => {
    const write = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    h.list.mockRejectedValue(Object.assign(new Error("connect ECONNREFUSED dsql.example"), { name: "DatabaseError" }));
    expect(await render()).toBe("");
    const lines = write.mock.calls.map((c) => JSON.parse(String(c[0])));
    expect(lines).toEqual([{ opsEvent: OPS_EVENTS.slackNoticeFailed, level: "info", where: "overview", error: "DatabaseError" }]);
  });
});
