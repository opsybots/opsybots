// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { currencyGap, currencyNote, type CurrencyInput } from "./currency";
import { buildAgentHealth } from "./health";
import type { AgentSummary } from "@/lib/discover";
import type { AgentRun } from "@/lib/schema/findings";
import type { ScheduleRule } from "@/lib/aws/eventbridge";

const NOW = new Date("2026-08-12T12:00:00Z");
const NOW_MS = NOW.getTime();
const DAY = 86_400_000;

const WEEKLY: ScheduleRule = {
  name: "x-iam-auditor-weekly",
  schedule_expression: "cron(0 13 ? * MON *)",
  state: "ENABLED",
};
const DAILY: ScheduleRule = {
  name: "x-security-scanner-daily",
  schedule_expression: "cron(0 13 ? * * *)",
  state: "ENABLED",
};

function ago(ms: number): string {
  return new Date(NOW_MS - ms).toISOString();
}

function input(over: Partial<CurrencyInput> = {}): CurrencyInput {
  return {
    lambda: { exists: true },
    schedules: [WEEKLY],
    lastRunAt: ago(3 * DAY),
    ...over,
  };
}

describe("currencyGap", () => {
  it("is null for a deployed agent whose newest run is inside twice its schedule", () => {
    expect(currencyGap(input(), NOW_MS)).toBeNull();
  });

  it("is stale for a weekly agent whose newest run is 90 days old", () => {
    expect(currencyGap(input({ lastRunAt: ago(90 * DAY) }), NOW_MS)).toBe("stale");
  });

  it("uses the agent's own cadence, so three days is stale for a daily agent", () => {
    expect(currencyGap(input({ schedules: [DAILY], lastRunAt: ago(3 * DAY) }), NOW_MS)).toBe("stale");
  });

  it("allows exactly twice the interval and calls one millisecond more stale", () => {
    expect(currencyGap(input({ lastRunAt: ago(14 * DAY) }), NOW_MS)).toBeNull();
    expect(currencyGap(input({ lastRunAt: ago(14 * DAY + 1) }), NOW_MS)).toBe("stale");
  });

  it("ignores a disabled schedule's cadence, so a paused daily rule beside a weekly one is not late", () => {
    const pausedDaily = { ...DAILY, state: "DISABLED" };
    const s = [pausedDaily, WEEKLY];
    expect(currencyGap(input({ schedules: s, lastRunAt: ago(3 * DAY) }), NOW_MS)).toBeNull();
  });

  it("is not_deployed when the agent's Lambda is gone, however fresh its findings are", () => {
    expect(currencyGap(input({ lambda: { exists: false } }), NOW_MS)).toBe("not_deployed");
  });

  it("is paused when every schedule the agent has is disabled", () => {
    const off = { ...WEEKLY, state: "DISABLED" };
    expect(currencyGap(input({ schedules: [off] }), NOW_MS)).toBe("paused");
  });

  it("is null with no schedule at all, where there is no cadence to be late against", () => {
    expect(currencyGap(input({ schedules: [], lastRunAt: ago(90 * DAY) }), NOW_MS)).toBeNull();
  });

  it("is null with no run, which the run status already reports as never run", () => {
    expect(currencyGap(input({ lastRunAt: null }), NOW_MS)).toBeNull();
  });
});

/**
 * The Overview and Fleet must not disagree about the same agent: Fleet listing it as needing
 * attention while the Overview paints it healthy is the defect (#788). So the gap is checked
 * against Fleet's own health row, built from the same inputs.
 */
describe("currencyGap agrees with Fleet", () => {
  function run(startedAt: string): AgentRun {
    return {
      schema_version: "1.0",
      agent_id: "iam-auditor",
      agent_version: "1.0.0",
      run_id: "01TEST",
      run_started_at: startedAt,
      run_completed_at: startedAt,
      run_status: "success",
      scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
      summary: {
        findings_count: 0,
        severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        headline: "h",
      },
      metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
      findings: [],
    };
  }

  const cases: { name: string; input: CurrencyInput }[] = [
    { name: "fresh", input: input() },
    { name: "stale weekly", input: input({ lastRunAt: ago(30 * DAY) }) },
    { name: "stale daily", input: input({ schedules: [DAILY], lastRunAt: ago(3 * DAY) }) },
    { name: "not deployed", input: input({ lambda: { exists: false } }) },
    { name: "paused", input: input({ schedules: [{ ...WEEKLY, state: "DISABLED" }] }) },
    { name: "no schedule", input: input({ schedules: [], lastRunAt: ago(90 * DAY) }) },
    {
      name: "disabled daily beside enabled weekly",
      input: input({ schedules: [{ ...DAILY, state: "DISABLED" }, WEEKLY], lastRunAt: ago(3 * DAY) }),
    },
  ];

  for (const c of cases) {
    it(`matches Fleet's operational status: ${c.name}`, () => {
      const s: AgentSummary = {
        agent_id: "iam-auditor",
        agent_version: "1.0.0",
        artifact_version: null,
        region_runs: [run(c.input.lastRunAt!)],
        runs_read_failed: false,
        state_read_failed: false,
        lambda: { exists: c.input.lambda.exists, function_name: "x-iam-auditor" },
        schedules: c.input.schedules,
      };
      const fleet = buildAgentHealth(s, NOW_MS).operational;
      expect(currencyGap(c.input, NOW_MS) ?? "ok").toBe(fleet);
    });
  }
});

describe("currencyNote", () => {
  it("says how old a stale agent's newest run is", () => {
    expect(currencyNote("stale", ago(30 * DAY), NOW)).toBe("Stale, last run 30d ago");
  });

  it("names a removed agent and a paused one in Fleet's words", () => {
    expect(currencyNote("not_deployed", ago(DAY), NOW)).toBe("Not deployed");
    expect(currencyNote("paused", ago(DAY), NOW)).toBe("Paused");
  });
});
