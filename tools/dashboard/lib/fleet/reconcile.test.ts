// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { diffSchedules, type ReconcileOp } from "./reconcile";
import type { DesiredSchedule } from "@/lib/tenancy/schedules-repo";
import type { ScheduleRule } from "@/lib/aws/eventbridge";

const desired = (over: Partial<DesiredSchedule> = {}): DesiredSchedule => ({
  agentId: "cost-watchdog",
  ruleName: "opsybots-cost-watchdog-weekly",
  scheduleExpression: "cron(0 13 ? * MON *)",
  enabled: true,
  ...over,
});
const live = (over: Partial<ScheduleRule> = {}): ScheduleRule => ({
  name: "opsybots-cost-watchdog-weekly",
  schedule_expression: "cron(0 13 ? * MON *)",
  state: "ENABLED",
  ...over,
});

describe("diffSchedules", () => {
  it("no ops when live already matches desired", () => {
    expect(diffSchedules([desired()], [live()])).toEqual([]);
  });
  it("emits a put when the expression drifted (e.g. a stack-update reset it)", () => {
    const ops = diffSchedules([desired({ scheduleExpression: "cron(0 14 ? * MON *)" })], [live()]);
    expect(ops).toEqual<ReconcileOp[]>([
      { kind: "put", ruleName: "opsybots-cost-watchdog-weekly", scheduleExpression: "cron(0 14 ? * MON *)", state: "ENABLED" },
    ]);
  });
  it("preserves a custom (non-preset) cron — it round-trips as the desired expression", () => {
    const ops = diffSchedules([desired({ scheduleExpression: "cron(0 14 ? * MON *)", enabled: true })], [live({ schedule_expression: "cron(0 13 ? * MON *)" })]);
    expect(ops[0]).toMatchObject({ kind: "put", scheduleExpression: "cron(0 14 ? * MON *)" });
  });
  it("emits enable/disable when only the state drifted", () => {
    expect(diffSchedules([desired({ enabled: false })], [live({ state: "ENABLED" })])).toEqual<ReconcileOp[]>([
      { kind: "disable", ruleName: "opsybots-cost-watchdog-weekly" },
    ]);
    expect(diffSchedules([desired({ enabled: true })], [live({ state: "DISABLED" })])).toEqual<ReconcileOp[]>([
      { kind: "enable", ruleName: "opsybots-cost-watchdog-weekly" },
    ]);
  });
  it("ignores desired rules with no matching live rule (rule deleted by a stack op)", () => {
    expect(diffSchedules([desired({ ruleName: "opsybots-gone" })], [live()])).toEqual([]);
  });
  it("ignores live rules with no desired row (never customized)", () => {
    expect(diffSchedules([], [live()])).toEqual([]);
  });
});
