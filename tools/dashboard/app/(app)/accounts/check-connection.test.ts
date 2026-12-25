// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

// checkConnection is what the connect wizard polls and what "Check now" on the Accounts page
// calls. A stack created in a Region other than the connection's leaves a findings bucket every
// probe is redirected away from, so without its own answer the connection reads "scanning"
// forever. These pin that answer: an error the admin can act on, naming both Regions.

const getPendingForTenant = vi.fn();
const getForTenant = vi.fn(async () => null);
const activate = vi.fn(async () => undefined);
const probeConnection = vi.fn();

vi.mock("@/lib/auth/rbac", () => ({ requireRole: vi.fn(async () => undefined) }));
vi.mock("@/lib/entitlement/guard", () => ({ requireTenantAccess: vi.fn(async () => undefined) }));
vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: async () => ({ tenantId: "t-1", scope: { kind: "all" } }),
}));
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ getPendingForTenant, getForTenant, activate }),
}));
vi.mock("@/lib/onboarding/verify", () => ({
  probeConnection,
  liveProbeDeps: {},
  probeBedrockAccess: vi.fn(),
  liveBedrockProbeDeps: {},
}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

const PENDING = {
  accountId: "111122223333",
  label: "Prod",
  roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
  externalId: "ext",
  region: "us-east-1",
  resourcePrefix: "opsybots",
};

beforeEach(() => {
  vi.clearAllMocks();
  getPendingForTenant.mockResolvedValue(PENDING);
});

describe("checkConnection", () => {
  it("probes the pending row in its own Region", async () => {
    probeConnection.mockResolvedValue({ state: "scanning" });
    const { checkConnection } = await import("./actions");
    expect(await checkConnection("111122223333")).toEqual({ state: "scanning" });
    expect(probeConnection.mock.calls[0]![0]).toEqual({
      roleArn: PENDING.roleArn,
      externalId: "ext",
      region: "us-east-1",
      bucket: "opsybots-agent-findings",
    });
  });

  it("reports a findings bucket in another Region as an error naming both Regions", async () => {
    probeConnection.mockResolvedValue({ state: "wrong_region", bucketRegion: "eu-west-1" });
    const { checkConnection } = await import("./actions");
    expect(await checkConnection("111122223333")).toEqual({
      state: "error",
      message:
        "The findings bucket for this connection is in eu-west-1, but the connection was set up for us-east-1. Remove the pending connection on the Accounts page, then connect again with Connect agents already deployed and the Region set to eu-west-1. That points the stack already in eu-west-1 at this dashboard without deleting it.",
    });
    // Nothing activates a connection whose bucket the dashboard cannot read.
    expect(activate).not.toHaveBeenCalled();
  });

  it("keeps the wrong-Region message free of em and en dashes", async () => {
    probeConnection.mockResolvedValue({ state: "wrong_region", bucketRegion: "ap-southeast-2" });
    const { checkConnection } = await import("./actions");
    const r = await checkConnection("111122223333");
    expect(r.message).toBeTruthy();
    expect(r.message).not.toMatch(/[–—]/);
  });

  it("still maps a transient probe failure to scanning", async () => {
    probeConnection.mockResolvedValue({ state: "unknown" });
    const { checkConnection } = await import("./actions");
    expect(await checkConnection("111122223333")).toEqual({ state: "scanning" });
  });

  it("activates the pending row once findings exist", async () => {
    probeConnection.mockResolvedValue({ state: "active" });
    const { checkConnection } = await import("./actions");
    expect(await checkConnection("111122223333")).toEqual({ state: "active" });
    expect(activate).toHaveBeenCalledWith("t-1", "111122223333");
  });
});
