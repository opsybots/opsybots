// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import type { Account } from "@/lib/multiaccount/registry";

/**
 * The production wiring of the manager probe, which is where finding 1 actually lived.
 *
 * `lib/fleet/manager-context`'s `managerAvailable()` catches its own errors and resolves `false`.
 * `gatherFootprintInputs` wraps every dep in `settled()` and reads the `ok` flag as "this read
 * succeeded", so wiring that function in meant `manager.ok` was true even when the probe had
 * failed, `anyReadSucceeded = functions.ok || manager.ok` could never be false in production, and
 * `reconcile`'s refuse-to-report-missing gate was dead code on every real account.
 *
 * Injected-dep tests cannot see this: they replace the very function whose contract was wrong.
 * So this file exercises `liveDeps` itself, with only the STS client underneath it mocked.
 */
vi.mock("@/lib/fleet/manager-context", () => ({
  managerContextForAccount: () => ({
    clients: {
      sts: {
        send: async () => {
          throw new Error("AccessDenied: not authorized to perform sts:AssumeRole");
        },
      },
    },
  }),
}));

const ACCOUNT: Account = {
  accountId: "123456789012",
  label: "Acme",
  roleArn: "arn:aws:iam::123456789012:role/acme-dashboard-reader",
  externalId: "x",
  region: "eu-west-1",
  resourcePrefix: "acme",
};

describe("liveDeps.probeManagerRole", () => {
  it("propagates a failed STS probe instead of swallowing it into a false", async () => {
    const { liveDeps } = await import("./observe");
    await expect(liveDeps(ACCOUNT).probeManagerRole()).rejects.toThrow("AccessDenied");
  });

  it("is the dep gatherFootprintInputs reads, so a failed probe cannot count as a read", async () => {
    // Ties the wiring above to the consequence: the probe rejects, every other dep is stubbed to
    // reject too, and anyReadSucceeded must come out false. Before the fix this combination
    // still produced `true`, and the page then rendered every declared resource as "Not found"
    // on an account we simply could not read.
    const { gatherFootprintInputs, liveDeps } = await import("./observe");
    const boom = async (): Promise<never> => {
      throw new Error("AccessDenied");
    };
    const out = await gatherFootprintInputs(ACCOUNT, ["cost-watchdog"], {
      ...liveDeps(ACCOUNT),
      listPrefixedFunctions: boom,
      listAgentIds: boom,
      describeAgent: boom,
      listRules: boom,
      listRunKeys: boom,
      fetchRunHeaders: boom,
      now: () => 0,
    });
    expect(out.observed.anyReadSucceeded).toBe(false);
    expect(out.observed.managerAssumable).toBe(false);
  });
});
