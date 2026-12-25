// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import type { Role } from "@/lib/auth/roles";

// slackChannelsFor hands channel names to the browser, so who may ask and about which account is
// what these pin. The role gate is the real one.

const resolveTenant = vi.fn();
const listOptionsForTenant = vi.fn();
const listChannels = vi.fn();
const requireTenantAccess = vi.fn(async () => undefined);

vi.mock("@/lib/entitlement/guard", () => ({ requireTenantAccess }));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: () => resolveTenant() }));
// No getForTenant here: it decrypts the ExternalId, which this read has no use for.
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ listOptionsForTenant }),
}));
vi.mock("@/lib/tenancy/slack-channels-repo", () => ({
  getSlackChannelsRepo: () => ({ list: listChannels }),
}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

const ID = "111122223333";
const SCOPE = { kind: "all" };
const channel = (name: string, over: object = {}) => ({
  name,
  coverage: "selected",
  accountIds: [],
  failingSince: null,
  ...over,
});

async function ask(role: Role, accountId = ID) {
  resolveTenant.mockResolvedValue({ tenantId: "t-1", role, scope: SCOPE });
  const { slackChannelsFor } = await import("./actions");
  return slackChannelsFor(accountId);
}

beforeEach(() => {
  vi.clearAllMocks();
  listOptionsForTenant.mockResolvedValue([{ accountId: ID, label: "Prod" }]);
  listChannels.mockResolvedValue([
    channel("MSP internal", { coverage: "every" }),
    channel("Dune Media", { accountIds: [ID], failingSince: new Date("2026-06-01T00:00:00Z") }),
    channel("Other client", { accountIds: ["444455556666"] }),
  ]);
});

describe("slackChannelsFor", () => {
  it("names the channels that cover the account, a failing one apart", async () => {
    expect(await ask("admin")).toEqual({ posting: ["MSP internal"], notWorking: ["Dune Media"] });
    expect(listOptionsForTenant).toHaveBeenCalledWith("t-1", SCOPE);
    expect(listChannels).toHaveBeenCalledWith("t-1");
    expect(requireTenantAccess).toHaveBeenCalled();
  });

  it.each(["viewer", "editor"] as const)("tells a %s nothing and reads no channel", async (role) => {
    expect(await ask(role)).toBeNull();
    expect(listChannels).not.toHaveBeenCalled();
  });

  it("gives null for an account that is not active on this tenant", async () => {
    expect(await ask("admin", "999999999999")).toBeNull();
    expect(listChannels).not.toHaveBeenCalled();
  });

  it("throws a database error rather than saying it cannot tell", async () => {
    listChannels.mockRejectedValue(new Error("db down"));
    await expect(ask("admin")).rejects.toThrow("db down");
  });
});
