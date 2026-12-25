// SPDX-License-Identifier: Apache-2.0
// Pure desired-vs-live schedule reconciliation. No I/O. The sweep (and the immediate post-upgrade
// recheck) execute the returned ops via the manager role. Expression drift takes precedence: a single
// PutRule sets both the expression and the desired state, so we never also emit a redundant enable/disable.
import type { DesiredSchedule } from "@/lib/tenancy/schedules-repo";
import type { ScheduleRule } from "@/lib/aws/eventbridge";

export type ReconcileOp =
  | { kind: "put"; ruleName: string; scheduleExpression: string; state: "ENABLED" | "DISABLED" }
  | { kind: "enable"; ruleName: string }
  | { kind: "disable"; ruleName: string };

export function diffSchedules(desired: DesiredSchedule[], live: ScheduleRule[]): ReconcileOp[] {
  const liveByName = new Map(live.map((r) => [r.name, r]));
  const ops: ReconcileOp[] = [];
  for (const d of desired) {
    const l = liveByName.get(d.ruleName);
    if (!l) continue; // desired rule not present live → nothing to reconcile (rule gone)
    const desiredState: "ENABLED" | "DISABLED" = d.enabled ? "ENABLED" : "DISABLED";
    const liveState = l.state === "DISABLED" ? "DISABLED" : "ENABLED";
    if (l.schedule_expression !== d.scheduleExpression) {
      // PutRule carries both expression + state in one call.
      ops.push({ kind: "put", ruleName: d.ruleName, scheduleExpression: d.scheduleExpression, state: desiredState });
    } else if (liveState !== desiredState) {
      ops.push(desiredState === "ENABLED" ? { kind: "enable", ruleName: d.ruleName } : { kind: "disable", ruleName: d.ruleName });
    }
  }
  return ops;
}
