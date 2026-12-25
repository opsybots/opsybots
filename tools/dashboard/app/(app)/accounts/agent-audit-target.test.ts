// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

// Run now and a schedule change used to record their agent as `{ type: "agent", id }` with no
// label, so the activity log read "a@example.com ran" with nothing after the verb and the export's
// target cell was empty. These pin the target each one records: the gate's (a denial, written
// before the account is read) names the agent, and the success row names the agent and the
// connected account it ran on.

const auditedGate = vi.fn();
// Rest-typed so the assertions below can index into mock.calls; a bare vi.fn() infers a
// zero-argument signature and tsc rejects calls[0][3].
const recordFor = vi.fn(async (..._args: unknown[]) => undefined);
const getForTenant = vi.fn(async () => ({
  accountId: "111122223333",
  label: "Production",
  roleArn: "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
  externalId: "x",
  region: "us-east-1",
  resourcePrefix: "opsybots",
}));
const listRunKeys = vi.fn(async () => []);
const invokeAgentAsync = vi.fn(async () => undefined);
const listAgentSchedules = vi.fn(async () => [
  { name: "opsybots-cost-watchdog-weekly", schedule_expression: "cron(0 13 ? * MON *)", state: "ENABLED" },
]);
const putRuleSchedule = vi.fn(async () => undefined);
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
vi.mock("@/lib/aws/s3", () => ({ listRunKeys }));
vi.mock("@/lib/aws/lambda", () => ({ invokeAgentAsync }));
vi.mock("@/lib/aws/eventbridge", () => ({
  listAgentSchedules,
  setRuleEnabled: vi.fn(),
  putRuleSchedule,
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

describe("triggerRun audit target", () => {
  it("names the agent on the gate and the agent and account on the success row", async () => {
    const { triggerRun } = await import("./actions");
    expect(await triggerRun("111122223333", "cost-watchdog")).toEqual({ ok: true, baselineKey: null });
    expect(auditedGate).toHaveBeenCalledWith("editor", "agent.run_triggered", {
      type: "agent",
      id: "cost-watchdog",
      label: "Cost Watchdog",
    });
    const call = recordFor.mock.calls[0]!;
    expect(call[1]).toBe("agent.run_triggered");
    expect(call[2]).toBe("success");
    expect(call[3]).toEqual({ type: "agent", id: "cost-watchdog", label: "Cost Watchdog on Production" });
    expect(call[4]).toEqual({ accountId: "111122223333" });
  });
});

describe("setRuleCadence audit target", () => {
  it("names the agent on the gate and the agent and account on the success row", async () => {
    const { setRuleCadence } = await import("./actions");
    expect(
      await setRuleCadence("111122223333", "cost-watchdog", "opsybots-cost-watchdog-weekly", "daily"),
    ).toEqual({ ok: true });
    expect(putRuleSchedule).toHaveBeenCalledTimes(1);
    expect(auditedGate).toHaveBeenCalledWith("editor", "agent.cadence_changed", {
      type: "agent",
      id: "cost-watchdog",
      label: "Cost Watchdog",
    });
    const call = recordFor.mock.calls[0]!;
    expect(call[1]).toBe("agent.cadence_changed");
    expect(call[2]).toBe("success");
    expect(call[3]).toEqual({ type: "agent", id: "cost-watchdog", label: "Cost Watchdog on Production" });
    expect(call[4]).toMatchObject({ accountId: "111122223333", preset: "daily" });
  });
});
