// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it, vi, beforeEach } from "vitest";

/**
 * loadUpdateView's and loadUpdateNotice's live wiring (customer-edition check-in and updates spec 4.7):
 * which accounts the page and the notice list. The repos are mocked, never the wiring, so this pins the
 * real calls: the no-decrypt summaries under the viewer's tenant and scope, filtered to active, and
 * never the decrypting list. The notice runs on every page for an admin, so it must also construct no
 * AWS client and read no stack: `clientsFor` and the stack reader are spies that must stay unused.
 */

const h = vi.hoisted(() => ({
  resolveTenant: vi.fn(),
  listSummariesForTenant: vi.fn(),
  listForTenant: vi.fn(),
  read: vi.fn(),
  installAccountId: vi.fn(),
  getForTenant: vi.fn(),
  clientsFor: vi.fn(),
  liveStackSend: vi.fn(),
  readDashboardStack: vi.fn(),
}));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: h.resolveTenant }));
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({
    listSummariesForTenant: h.listSummariesForTenant,
    listForTenant: h.listForTenant,
    getForTenant: h.getForTenant,
  }),
}));
vi.mock("@/lib/aws/client", async (io) => ({ ...(await io<typeof import("@/lib/aws/client")>()), clientsFor: h.clientsFor }));
vi.mock("@/lib/updates/stack-status", async (io) => ({
  ...(await io<typeof import("./stack-status")>()),
  liveStackSend: h.liveStackSend,
  readDashboardStack: h.readDashboardStack,
}));
vi.mock("@/lib/updates/release-check-repo", () => ({ makeReleaseCheckRepo: () => ({ read: h.read }) }));
vi.mock("@/lib/install/account-id", () => ({ installAccountId: h.installAccountId }));
vi.mock("@/lib/tenancy/db", () => ({ getDb: () => ({}) }));

import { loadUpdateNotice, loadUpdatePlan, loadUpdateView } from "./load";

const SCOPE = { kind: "all" } as const;
const summary = (accountId: string, status: string) => ({
  accountId,
  label: `Account ${accountId.slice(0, 4)}`,
  status,
  region: "eu-west-1",
  enabledAgents: null,
});

beforeEach(() => {
  for (const fn of Object.values(h)) fn.mockReset();
  h.resolveTenant.mockResolvedValue({ tenantId: "t-1", scope: SCOPE });
  h.read.mockResolvedValue(null);
  h.installAccountId.mockResolvedValue("123456789012");
  h.listSummariesForTenant.mockResolvedValue([
    summary("111111111111", "active"),
    summary("222222222222", "pending"),
    summary("333333333333", "disabled"),
    summary("444444444444", "tearing_down"),
    summary("555555555555", "active"),
  ]);
});

describe("loadUpdateView's live account list", () => {
  it("lists only the active accounts, from the no-decrypt summaries under the viewer's tenant and scope", async () => {
    const view = await loadUpdateView();
    expect(view.steps.steps.slice(1).map((s) => (s.kind === "account" ? s.awsAccountId : s.kind))).toEqual([
      "111111111111",
      "555555555555",
    ]);
    expect(h.listSummariesForTenant).toHaveBeenCalledExactlyOnceWith("t-1", SCOPE);
    // The decrypting list (a KMS call per account, and one bad row fails it) is never asked.
    expect(h.listForTenant).not.toHaveBeenCalled();
  });

  it("carries each summary's managedByStack, so the dashboard's own account joins step 1 instead of a step of its own", async () => {
    h.listSummariesForTenant.mockResolvedValue([
      summary("111111111111", "active"),
      { ...summary("555555555555", "active"), managedByStack: "arn:aws:cloudformation:eu-west-1:555555555555:stack/opsybots-dashboard/x" },
    ]);
    const view = await loadUpdateView();
    expect(view.steps.steps.slice(1).map((s) => (s.kind === "account" ? s.awsAccountId : s.kind))).toEqual(["111111111111"]);
    expect(view.steps.steps[0]).toMatchObject({ kind: "dashboard", includesAgents: true });
  });

  it("reads the plan for Check again without listing any account", async () => {
    const planned = await loadUpdatePlan();
    expect(planned).toEqual({ check: "not-checked", plan: null });
    expect(h.resolveTenant).not.toHaveBeenCalled();
    expect(h.listSummariesForTenant).not.toHaveBeenCalled();
  });
});

describe("loadUpdateNotice's live wiring", () => {
  it("counts accounts left from the no-decrypt list, and constructs no AWS client, reads no stack and decrypts nothing", async () => {
    // No index stored yet, so there is no plan; one active account's stored version is behind any release.
    h.read.mockResolvedValue({
      index: null,
      indexCheckedAt: null,
      lastError: null,
      accounts: [{ connectedAccountId: "111111111111", awsAccountId: "111111111111", lowest: "v0.0.1", readAt: "2026-12-05T09:00:00.000Z" }],
      accountsReadBy: null,
    });
    expect(await loadUpdateNotice()).toEqual({ kind: "finish", accountsLeft: 1 });
    expect(h.listSummariesForTenant).toHaveBeenCalledExactlyOnceWith("t-1", SCOPE);
    expect(h.listForTenant).not.toHaveBeenCalled();
    expect(h.getForTenant).not.toHaveBeenCalled();
    expect(h.clientsFor).not.toHaveBeenCalled();
    expect(h.liveStackSend).not.toHaveBeenCalled();
    expect(h.readDashboardStack).not.toHaveBeenCalled();
    // No STS call either: only Settings, Updates names the account.
    expect(h.installAccountId).not.toHaveBeenCalled();
  });
});
