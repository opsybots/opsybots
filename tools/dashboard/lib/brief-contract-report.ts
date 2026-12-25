// SPDX-License-Identifier: Apache-2.0
/**
 * Turns a contract violation list into ops markers. Split by whether the rule indicates a defect
 * that should page (structural breakage, a privacy repair) or a signal to query later (the
 * report-only prose heuristics).
 *
 * Deliberately emits COUNTS PER RULE and nothing else. The field paths and matched text are
 * useful in a test but would put brief prose, and potentially the customer resource identifier
 * that resource-id-in-prose exists to suppress, into the dashboard's CloudWatch.
 */
import { logOpsError, logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import type { Violation, ViolationRule } from "@/lib/brief-contract";

const ALARMABLE = new Set<ViolationRule>([
  "pillar-note-unknown-key",
  "pillar-note-missing",
  "priority-unknown-finding-id",
  "priority-all-finding-ids-unknown",
  "resource-id-in-prose",
]);

function counts(violations: Violation[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const v of violations) out[v.rule] = (out[v.rule] ?? 0) + 1;
  return out;
}

export function reportViolations(violations: Violation[]): void {
  if (violations.length === 0) return;
  const alarmable = violations.filter((v) => ALARMABLE.has(v.rule));
  const notices = violations.filter((v) => !ALARMABLE.has(v.rule));
  if (alarmable.length > 0) logOpsError(OPS_EVENTS.briefContractViolation, counts(alarmable));
  if (notices.length > 0) logOpsInfo(OPS_EVENTS.briefContractNotice, counts(notices));
}
