// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { readFileSync } from "node:fs";
import type { AccountSummary, TeardownInfo } from "@/lib/tenancy/accounts-repo";
import type { Role } from "@/lib/auth/roles";

const listSummariesForTenant = vi.fn<(t: string, s: unknown) => Promise<AccountSummary[]>>();
const getForTenant = vi.fn();
const getForTeardown = vi.fn<(t: string, a: string) => Promise<TeardownInfo | null>>();
const resolveTenant = vi.fn();
const listChannels = vi.fn();

vi.mock("@/lib/tenancy/slack-channels-repo", () => ({
  getSlackChannelsRepo: () => ({ list: listChannels }),
}));

vi.mock("@/lib/tenancy/accounts-repo", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/tenancy/accounts-repo")>()),
  getAccountsRepo: () => ({ listSummariesForTenant, getForTenant, getForTeardown }),
}));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: () => resolveTenant() }));

// These four sibling components all transitively import "../actions", which pulls in
// "@/lib/auth/rbac" and "@/lib/entitlement/guard" (both reach the tenancy database). None of them
// render in the tearing_down/non-active path this test exercises, so a bare stub is enough to let
// the page module load.
vi.mock("./inference-notice", () => ({ InferenceNotice: () => null }));
const manageArea = vi.hoisted(() => () => null);
vi.mock("./manage-area", () => ({ ManageArea: manageArea }));
vi.mock("./schedule-cell", () => ({ ScheduleCell: () => null }));
vi.mock("./agent-actions", () => ({ AgentActions: () => null }));

function summary(over: Partial<AccountSummary> = {}): AccountSummary {
  return {
    accountId: "111122223333",
    label: "Production",
    status: "tearing_down",
    region: "us-east-1",
    enabledAgents: null,
    managedByStack: null,
    ...over,
  };
}

async function renderPage(role: Role, over: Partial<AccountSummary> = {}) {
  listSummariesForTenant.mockResolvedValue([summary(over)]);
  getForTeardown.mockResolvedValue(null);
  resolveTenant.mockResolvedValue({ tenantId: "t1", role, scope: { kind: "all" } });
  const { default: Page } = await import("./page");
  return Page({ params: Promise.resolve({ accountId: "111122223333" }) });
}

beforeEach(() => {
  listSummariesForTenant.mockReset();
  getForTenant.mockReset();
  getForTeardown.mockReset();
  resolveTenant.mockReset();
  listChannels.mockReset();
  listChannels.mockResolvedValue([]);
});

describe("AccountDetailPage teardown decrypt", () => {
  // The account is tearing_down in every case below, which is the only status that ever makes
  // the page consider calling getForTeardown. getForTeardown KMS-decrypts the connection's
  // ExternalId (lib/tenancy/accounts-repo.ts), so it must run only for a caller who can act on
  // that value, i.e. an admin. See issue #541.

  it("does not decrypt the teardown ExternalId for a viewer", async () => {
    await renderPage("viewer");
    expect(getForTeardown).not.toHaveBeenCalled();
  });

  it("does not decrypt the teardown ExternalId for an editor", async () => {
    await renderPage("editor");
    expect(getForTeardown).not.toHaveBeenCalled();
  });

  it("decrypts the teardown ExternalId for an admin", async () => {
    await renderPage("admin");
    expect(getForTeardown).toHaveBeenCalledWith("t1", "111122223333");
  });
});

/** The props the page handed ManageArea. */
function manageAreaProps(node: unknown): Record<string, unknown> | null {
  if (Array.isArray(node)) return node.map(manageAreaProps).find(Boolean) ?? null;
  if (!node || typeof node !== "object" || !("props" in node)) return null;
  const el = node as { type: unknown; props: Record<string, unknown> };
  return el.type === manageArea ? el.props : manageAreaProps(el.props.children);
}

describe("AccountDetailPage Slack channels left without accounts", () => {
  it.each(["viewer", "editor"] as const)("reads no channel for a %s", async (role) => {
    await renderPage(role);
    expect(listChannels).not.toHaveBeenCalled();
  });

  it("reads none for an account the dashboard's own stack runs, which has no teardown panel", async () => {
    await renderPage("admin", { managedByStack: "arn:aws:cloudformation:us-east-1:111122223333:stack/d/1" });
    expect(listChannels).not.toHaveBeenCalled();
  });

  it("names the channels that only this account is ticked in, for an admin", async () => {
    listChannels.mockResolvedValue([
      { name: "Acme Retail", coverage: "selected", accountIds: ["111122223333"] },
      { name: "Shared", coverage: "selected", accountIds: ["111122223333", "444455556666"] },
    ]);
    const page = await renderPage("admin");
    expect(listChannels).toHaveBeenCalledWith("t1");
    expect(manageAreaProps(page)?.slackChannelsLeft).toEqual(["Acme Retail"]);
    expect(manageAreaProps(page)?.slackChannelsTicked).toEqual(["Acme Retail", "Shared"]);
    expect(listChannels).toHaveBeenCalledTimes(1);
  });

  // An admin may be here to pause agents or finish a teardown.
  it("still renders when the channels can't be read, and logs the error NAME only", async () => {
    const write = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    listChannels.mockRejectedValue(
      Object.assign(new Error("connect ECONNREFUSED dsql.example"), { name: "DatabaseError" }),
    );
    const page = await renderPage("admin");
    expect(manageAreaProps(page)).toMatchObject({ slackChannelsLeft: [], slackChannelsTicked: [] });
    const lines = write.mock.calls.map((c) => JSON.parse(String(c[0])));
    write.mockRestore();
    expect(lines).toEqual([
      { opsEvent: "slack_notice_failed", level: "info", where: "teardown", error: "DatabaseError" },
    ]);
  });
});

// Check-in and updates spec 4.7, "The notice": the account page's update line is for an account with an
// agent KNOWN to be behind the dashboard's version (anyKnownBehind), NOT the health rows'
// upgradeAvailable, which counts an unreadable version as an upgrade (#362) where Settings, Updates
// says "Couldn't check", and the two pages must not contradict each other. What this guards is the
// source, the way app/(app)/page.test.ts pins the Overview: the flag comes from anyKnownBehind and
// reaches ManageArea unchanged. upgradeAvailable may still feed the version badge, never the line.
describe("AccountDetailPage update line", () => {
  const source = readFileSync(new URL("./page.tsx", import.meta.url), "utf8");

  it("derives the update line from anyKnownBehind, never from upgradeAvailable", () => {
    expect(source).toContain('import { anyKnownBehind } from "@/lib/fleet/upgrade-notice";');
    const derivation = /const knownBehind = ([^;]+);/.exec(source)?.[1];
    expect(derivation).toBe("health ? anyKnownBehind(health.rows, LATEST_ARTIFACT_VERSION) : false");
  });

  it("hands ManageArea that flag and nothing derived from upgradeAvailable", () => {
    const start = source.indexOf("<ManageArea");
    expect(start).toBeGreaterThan(-1);
    const manageArea = source.slice(start, source.indexOf("/>", start));
    expect(manageArea).toContain("knownBehind={knownBehind}");
    expect(manageArea).not.toMatch(/upgradeAvailable/);
  });
});
