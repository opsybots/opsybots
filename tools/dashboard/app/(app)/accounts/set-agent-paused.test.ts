// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

// Neither the person nor the activity log may be told that an agent was paused when no EventBridge
// rule was touched. The two ways that happens are a schedule listing that threw (swallowed into an empty array) and a
// listing that held no rule this account manages.

const auditedGate = vi.fn();
// Rest-typed so the assertions below can index into mock.calls; a bare vi.fn() infers a
// zero-argument signature and tsc rejects calls[0][1].
const recordFor = vi.fn(async (..._args: unknown[]) => undefined);
const getForTenant = vi.fn(async () => ({
  accountId: "111122223333",
  label: "Prod",
  roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
  externalId: "x",
  region: "us-east-1",
  resourcePrefix: "opsybots",
}));
const listAgentSchedules = vi.fn(async () => [
  { name: "opsybots-cost-watchdog-weekly", schedule_expression: "cron(0 13 ? * MON *)", state: "ENABLED" },
]);
const setRuleEnabled = vi.fn(async () => undefined);
const upsert = vi.fn(async () => undefined);

vi.mock("@/lib/auth/rbac", () => ({ requireRole: vi.fn() }));
vi.mock("@/lib/entitlement/guard", () => ({ requireTenantAccess: vi.fn(async () => undefined) }));
vi.mock("@/lib/audit/gate", () => ({
  auditedGate,
  recordFor,
  auditBestEffort: async (_action: string, write: () => Promise<void>) => {
    try {
      await write();
    } catch {
      /* mirrors the real helper: swallow */
    }
  },
}));
vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: async () => ({ tenantId: "t-1", userId: "u-1", role: "editor" }),
}));
vi.mock("@/lib/tenancy/accounts-repo", () => ({ getAccountsRepo: () => ({ getForTenant }) }));
vi.mock("@/lib/tenancy/schedules-repo", () => ({ getSchedulesRepo: () => ({ upsert }) }));
vi.mock("@/lib/aws/eventbridge", () => ({
  listAgentSchedules,
  setRuleEnabled,
  putRuleSchedule: vi.fn(),
}));
vi.mock("@/lib/multiaccount/context", () => ({ contextForAccount: () => ({}) }));
vi.mock("@/lib/fleet/manager-context", () => ({ managerContextForAccount: () => ({}) }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

beforeEach(() => {
  vi.clearAllMocks();
  auditedGate.mockResolvedValue({
    ok: true,
    ctx: { tenantId: "t-1", userId: "u-1", email: "a@example.com", role: "editor" },
  });
});

describe("setAgentPaused audit outcome", () => {
  it("records a success naming how many rules it toggled", async () => {
    const { setAgentPaused } = await import("./actions");
    expect(await setAgentPaused("111122223333", "cost-watchdog", true)).toEqual({ ok: true });
    expect(setRuleEnabled).toHaveBeenCalledTimes(1);
    const call = recordFor.mock.calls[0]!;
    expect(call[1]).toBe("agent.paused");
    expect(call[2]).toBe("success");
    expect(call[4]).toEqual({ accountId: "111122223333", rules: 1 });
  });

  // The .catch(() => []) on the listing means an AWS failure is indistinguishable from "no rules"
  // by the time the loop runs, so the flag has to be captured in the catch itself.
  it("records a FAILURE when the schedule listing threw", async () => {
    listAgentSchedules.mockRejectedValueOnce(new Error("AccessDenied"));
    const { setAgentPaused } = await import("./actions");
    expect(await setAgentPaused("111122223333", "cost-watchdog", true)).toEqual({
      ok: false,
      message: "Couldn't read this agent's schedule, so it was not paused. Try again.",
    });
    expect(setRuleEnabled).not.toHaveBeenCalled();
    const call = recordFor.mock.calls[0]!;
    expect(call[2]).toBe("failed");
    expect(call[4]).toMatchObject({ reason: "schedule_listing_failed" });
  });

  it("records a FAILURE when no rule belongs to this account's prefix", async () => {
    listAgentSchedules.mockResolvedValueOnce([
      { name: "someone-elses-rule", schedule_expression: "rate(1 day)", state: "ENABLED" },
    ]);
    const { setAgentPaused } = await import("./actions");
    expect(await setAgentPaused("111122223333", "cost-watchdog", false)).toEqual({
      ok: false,
      message: "This agent has no schedule in this account, so there was nothing to resume.",
    });
    expect(setRuleEnabled).not.toHaveBeenCalled();
    const call = recordFor.mock.calls[0]!;
    expect(call[1]).toBe("agent.resumed");
    expect(call[2]).toBe("failed");
    expect(call[4]).toMatchObject({ reason: "no_managed_rules" });
  });

  // Pause and resume used to record their agent as `{ type: "agent", id }` with no label, so the
  // activity log read "a@example.com paused" with nothing after the verb. The gate's denial is
  // written before the account is read, so it names the agent alone.
  it("names the agent on the gate and the agent and account on the recorded row", async () => {
    const { setAgentPaused } = await import("./actions");
    await setAgentPaused("111122223333", "cost-watchdog", true);
    expect(auditedGate).toHaveBeenCalledWith("editor", "agent.paused", {
      type: "agent",
      id: "cost-watchdog",
      label: "Cost Watchdog",
    });
    expect(recordFor.mock.calls[0]![3]).toEqual({
      type: "agent",
      id: "cost-watchdog",
      label: "Cost Watchdog on Prod",
    });
  });

  it("labels a failed resume the same way", async () => {
    listAgentSchedules.mockRejectedValueOnce(new Error("AccessDenied"));
    const { setAgentPaused } = await import("./actions");
    await setAgentPaused("111122223333", "cost-watchdog", false);
    expect(auditedGate).toHaveBeenCalledWith("editor", "agent.resumed", {
      type: "agent",
      id: "cost-watchdog",
      label: "Cost Watchdog",
    });
    const call = recordFor.mock.calls[0]!;
    expect(call[2]).toBe("failed");
    expect(call[3]).toEqual({ type: "agent", id: "cost-watchdog", label: "Cost Watchdog on Prod" });
  });

  // The AWS call already landed by the time the audit write runs, so a failing insert must not
  // turn a real pause into a reported failure (spec section 7.3, via auditBestEffort).
  it("still reports ok when the audit write fails", async () => {
    recordFor.mockRejectedValueOnce(new Error("db down"));
    const { setAgentPaused } = await import("./actions");
    expect(await setAgentPaused("111122223333", "cost-watchdog", true)).toEqual({ ok: true });
    expect(setRuleEnabled).toHaveBeenCalledTimes(1);
  });
});

// The id becomes the prefix of the schedule rules that are changed: an empty one is every agent's, and
// "dashboard-jobs" is the dashboard's own background jobs when the agents share its prefix.
it("refuses an agent that is not on the roster, without reading or changing a schedule", async () => {
  const { setAgentPaused, setRuleCadence, triggerRun, pollForNewRun } = await import("./actions");
  for (const agentId of ["", "dashboard-jobs", "cost-watchdog/account_id=444455556666", "constructor"]) {
    const refused = { ok: false, message: "Unknown agent." };
    expect(await setAgentPaused("111122223333", agentId, true)).toEqual(refused);
    expect(await setRuleCadence("111122223333", agentId, "opsybots-dashboard-jobs", "weekly")).toEqual(refused);
    expect(await triggerRun("111122223333", agentId)).toEqual(refused);
    expect(await pollForNewRun("111122223333", agentId, null)).toEqual({ newRun: false });
  }
  expect(listAgentSchedules).not.toHaveBeenCalled();
  expect(setRuleEnabled).not.toHaveBeenCalled();
});
