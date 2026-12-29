// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import type { AgentRun } from "@/lib/schema/findings";
import type { AgentSummary } from "@/lib/discover";
import {
  buildAgentHealth,
  rollupAccountBadge,
  accountSummaryParts,
  problemsFirst,
  humanizeSchedule,
  formatAge,
  operationalStatus,
  cadenceIntervalMs,
  shortestEnabledIntervalMs,
  fleetVersionSummary,
  type AgentRuleView,
  type AgentHealthRow,
  type SummaryPart,
} from "./health";
import { LATEST_ARTIFACT_VERSION } from "@/lib/onboarding/launch-url";

const NOW = 1_800_000_000_000; // fixed clock
const DAY = 86_400_000;

function run(over: Partial<AgentRun> = {}): AgentRun {
  return {
    schema_version: "1.0",
    agent_id: "cost-watchdog",
    agent_version: "v0.4.0",
    run_id: "r1",
    run_started_at: new Date(NOW - 2 * DAY).toISOString(),
    run_completed_at: new Date(NOW - 2 * DAY).toISOString(),
    run_status: "success",
    run_error: null,
    scope: { aws_account_id: "111122223333", aws_region: "us-east-1", environment: "prod" },
    summary: {
      findings_count: 3,
      severity_counts: { critical: 0, high: 0, medium: 1, low: 1, info: 1 },
      headline: "ok",
    },
    metrics: { tokens_input: 1, tokens_output: 1, model_cost_usd: 0, duration_seconds: 1 },
    findings: [],
    ...over,
  };
}

function summary(
  over: Partial<AgentSummary> & { last_run?: AgentRun | null } = {},
): AgentSummary {
  const { last_run, ...rest } = over;
  return {
    agent_id: "cost-watchdog",
    agent_version: "v0.4.0",
    artifact_version: null,
    region_runs: last_run !== undefined ? (last_run ? [last_run] : []) : [run()],
    runs_read_failed: false,
    state_read_failed: false,
    lambda: { exists: true, function_name: "opsybots-cost-watchdog" },
    schedules: [
      { name: "opsybots-cost-watchdog-weekly", schedule_expression: "cron(0 13 ? * MON *)", state: "ENABLED" },
    ],
    ...rest,
  };
}

describe("humanizeSchedule", () => {
  it("renders rate, weekly cron, daily cron, and falls back to raw", () => {
    expect(humanizeSchedule("rate(1 day)")).toBe("every 1 day");
    expect(humanizeSchedule("cron(0 13 ? * MON *)")).toBe("weekly (Mon)");
    expect(humanizeSchedule("cron(0 13 ? * * *)")).toBe("daily");
    expect(humanizeSchedule("cron(0 13 1 * ? *)")).toBe("monthly");
    expect(humanizeSchedule(undefined)).toBe("no schedule");
    expect(humanizeSchedule("cron(weird)")).toBe("cron(weird)");
    // Staggered weekly (off the 13:00 canonical hour) still reads as weekly.
    expect(humanizeSchedule("cron(0 15 ? * MON *)")).toBe("weekly (Mon)");
  });
});

describe("formatAge", () => {
  it("humanizes durations", () => {
    expect(formatAge(null)).toBe("never");
    expect(formatAge(30_000)).toBe("just now");
    expect(formatAge(5 * 60_000)).toBe("5m ago");
    expect(formatAge(3 * 3_600_000)).toBe("3h ago");
    expect(formatAge(2 * DAY)).toBe("2d ago");
  });
});

describe("buildAgentHealth", () => {
  it("maps a healthy, recently-run agent", () => {
    const h = buildAgentHealth(summary(), NOW);
    expect(h).toMatchObject({
      agentId: "cost-watchdog",
      displayName: "Cost Watchdog",
      operational: "ok",
      deployed: true,
      paused: false,
      scheduleSummary: "weekly (Mon)",
      deployedVersion: "v0.4.0",
      lastRunLabel: "2d ago",
      lastError: null,
      attention: false,
    });
    expect(h.lastRunAgeMs).toBe(2 * DAY);
  });

  it("flags attention when not deployed", () => {
    const h = buildAgentHealth(summary({ lambda: { exists: false, function_name: "x" } }), NOW);
    expect(h.deployed).toBe(false);
    expect(h.attention).toBe(true);
  });

  it("flags attention + paused when all schedules are DISABLED", () => {
    const h = buildAgentHealth(
      summary({ schedules: [{ name: "n", schedule_expression: "cron(0 13 ? * MON *)", state: "DISABLED" }] }),
      NOW,
    );
    expect(h.paused).toBe(true);
    expect(h.attention).toBe(true);
  });

  it("surfaces a failed/partial last run as an error + attention", () => {
    const h = buildAgentHealth(summary({ last_run: run({ run_status: "partial", run_error: "scanner X failed" }) }), NOW);
    expect(h.lastError).toBe("scanner X failed");
    expect(h.attention).toBe(true);
  });

  it("has no error text for a run that recorded none, rather than repeating its status", () => {
    const h = buildAgentHealth(summary({ last_run: run({ run_status: "partial", run_error: null }) }), NOW);
    expect(h.operational).toBe("partial");
    expect(h.lastError).toBeNull();
  });

  it("flags attention when stale (older than 2x the weekly cadence)", () => {
    const fresh = buildAgentHealth(summary({ last_run: run({ run_started_at: new Date(NOW - 13 * DAY).toISOString() }) }), NOW);
    expect(fresh.attention).toBe(false);
    const h = buildAgentHealth(summary({ last_run: run({ run_started_at: new Date(NOW - 15 * DAY).toISOString() }) }), NOW);
    expect(h.operational).toBe("stale");
    expect(h.attention).toBe(true);
  });

  it("handles an agent that has never run", () => {
    const h = buildAgentHealth(summary({ last_run: null, agent_version: null }), NOW);
    expect(h.operational).toBe("pending");
    expect(h.lastRunAgeMs).toBeNull();
    expect(h.lastRunLabel).toBe("never");
    expect(h.deployedVersion).toBeNull();
  });
});

describe("rollupAccountBadge", () => {
  it("ok when all deployed + no attention + current version", () => {
    expect(rollupAccountBadge([buildAgentHealth(summary({ artifact_version: LATEST_ARTIFACT_VERSION }), NOW)])).toBe("ok");
  });
  it("upgrade when deployed + no attention but artifact version is behind", () => {
    expect(rollupAccountBadge([buildAgentHealth(summary({ artifact_version: null }), NOW)])).toBe("upgrade");
  });
  it("attention when any row needs attention (wins over upgrade)", () => {
    const rows = [buildAgentHealth(summary({ artifact_version: LATEST_ARTIFACT_VERSION }), NOW), buildAgentHealth(summary({ schedules: [{ name: "n", state: "DISABLED", schedule_expression: "cron(0 13 ? * MON *)" }] }), NOW)];
    expect(rollupAccountBadge(rows)).toBe("attention");
  });
  it("attention when inference has been silently degrading, even with every row healthy", () => {
    // Never "disconnected": the account works and its findings still arrive, they are just
    // weaker than the customer thinks. Ranking it as an outage devalues the outage badge.
    const rows = [buildAgentHealth(summary({ artifact_version: LATEST_ARTIFACT_VERSION }), NOW)];
    expect(rollupAccountBadge(rows)).toBe("ok");
    expect(
      rollupAccountBadge(rows, {
        kind: "runs_unreviewed",
        region: "eu-west-1",
        detail: "d",
        cause: "unknown_denial",
      }),
    ).toBe("attention");
  });
  it("disconnected when empty or nothing deployed", () => {
    expect(rollupAccountBadge([])).toBe("disconnected");
    expect(rollupAccountBadge([buildAgentHealth(summary({ lambda: { exists: false, function_name: "x" } }), NOW)])).toBe("disconnected");
  });
});

describe("buildAgentHealth carries llm_status onto the row", () => {
  it("reads the representative run's provenance, and null when there is none", () => {
    // The account roll-up reads this rather than re-deriving from region_runs, so a run whose
    // metrics predate provenance must land as null (unknown), never as a status.
    const withStatus = buildAgentHealth(
      summary({ region_runs: [run({ metrics: { ...run().metrics, llm_status: "fallback" } })] }),
      NOW,
    );
    expect(withStatus.llmStatus).toBe("fallback");
    const legacy = buildAgentHealth(summary({ region_runs: [run()] }), NOW);
    expect(legacy.llmStatus).toBeNull();
  });
});

describe("buildAgentHealth rules projection", () => {
  it("projects each schedule rule as { name, scheduleExpression, enabled }", () => {
    const h = buildAgentHealth(
      summary({
        schedules: [
          { name: "opsybots-security-scanner-tier1", schedule_expression: "cron(0 13 ? * * *)", state: "ENABLED" },
          { name: "opsybots-security-scanner-full", schedule_expression: "cron(0 14 ? * MON *)", state: "DISABLED" },
        ],
      }),
      NOW,
    );
    expect(h.rules).toEqual([
      { name: "opsybots-security-scanner-tier1", scheduleExpression: "cron(0 13 ? * * *)", enabled: true },
      { name: "opsybots-security-scanner-full", scheduleExpression: "cron(0 14 ? * MON *)", enabled: false },
    ]);
  });
});

const NO_SEVERITY = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

/** Minimal AgentHealthRow factory for accountSummaryParts tests, which only vary `attention` and
 *  `lastRunAgeMs`. */
function row(over: Partial<AgentHealthRow> = {}): AgentHealthRow {
  return {
    agentId: "a",
    displayName: "Agent",
    operational: "ok",
    deployed: true,
    paused: false,
    scheduleSummary: "weekly (Mon)",
    deployedVersion: "v1",
    artifactVersion: "v1",
    upgradeAvailable: false,
    lastRunAgeMs: 2 * DAY,
    lastRunLabel: "2d ago",
    lastError: null,
    llmStatus: null,
    attention: false,
    rules: [],
    ...over,
  };
}

/** The summary as the card renders it: its parts' text joined, as the card joins them. */
function lineOf(...args: Parameters<typeof accountSummaryParts>): string {
  return accountSummaryParts(...args).map((p) => p.text).join(" · ");
}

function toneOf(parts: SummaryPart[], text: RegExp): SummaryPart["tone"] | undefined {
  return parts.find((p) => text.test(p.text))?.tone;
}

describe("accountSummaryParts", () => {
  it("counts agents + newest scan age", () => {
    expect(lineOf([buildAgentHealth(summary(), NOW)], NO_SEVERITY)).toBe("1 agent · last scan 2d ago");
  });
  it("handles no scans", () => {
    expect(lineOf([buildAgentHealth(summary({ last_run: null }), NOW)], NO_SEVERITY)).toBe("1 agent · no scans yet");
  });

  it("says what each agent that needs attention needs it for", () => {
    const rows = [
      row({ agentId: "a", operational: "partial", attention: true }),
      row({ agentId: "b", operational: "partial", attention: true }),
      row({ agentId: "c", operational: "paused", attention: true }),
      row({ agentId: "d" }),
    ];
    expect(lineOf(rows, NO_SEVERITY)).toBe(
      "4 agents · 2 agents couldn't check everything · 1 agent paused · last scan 2d ago",
    );
    expect(lineOf([row(), row({ operational: "pending" })], NO_SEVERITY)).toBe("2 agents · last scan 2d ago");
  });

  it.each(["not_deployed", "unreadable", "paused", "failed", "partial", "stale"] as const)(
    "never leaves the attention badge unexplained: %s",
    (operational) => {
      const parts = accountSummaryParts([row({ operational, attention: true })], NO_SEVERITY);
      expect(parts.filter((p) => p.tone === "attention")).toHaveLength(1);
    },
  );

  it("explains the badge when it is the model review that is missing", () => {
    const finding = { kind: "runs_unreviewed", region: "us-east-1", detail: "", cause: "unknown_denial" } as const;
    expect(rollupAccountBadge([row()], finding)).toBe("attention");
    expect(lineOf([row()], NO_SEVERITY, finding)).toContain("findings written without model review");
  });

  it("names critical and high findings, and omits the clause entirely at zero", () => {
    const rows = [row({})];
    const line = lineOf(rows, { ...NO_SEVERITY, critical: 3, high: 12 });
    expect(line).toContain("3 critical, 12 high");
    // The severities alone name no noun: "3 critical, 12 high" reads as three of something
    // unspecified to a customer who isn't an AWS expert. The clause must say what is being
    // counted, appended once rather than after each severity ("findings" not "critical
    // findings, high findings").
    expect(line).toContain("findings");
    expect(lineOf(rows, NO_SEVERITY)).not.toMatch(/critical|high/);
  });

  it("counts only critical and high, matching what the rest of the dashboard calls risk", () => {
    const line = lineOf([row({})], { ...NO_SEVERITY, medium: 9, low: 4, info: 40 });
    expect(line).not.toMatch(/critical|high|medium|low|info/);
  });

  it("never lets an unreachable account's zeros read as good news", () => {
    // A disconnected account has no rows and all-zero counts, exactly like a clean one. The line
    // must therefore claim nothing about health in either case; the badge is what distinguishes
    // them. This is the same false-claim-of-health rule that rewrote overallPosture in phase 4.
    const line = lineOf([], NO_SEVERITY);
    expect(line).not.toMatch(/healthy|clear|all good|no findings|no issues/i);
  });

  it("names agents whose findings could not be read, and counts no agent twice (#535)", () => {
    const rows = [
      row({ agentId: "a", operational: "unreadable", attention: true, lastRunAgeMs: null }),
      row({ agentId: "b", operational: "failed", attention: true }),
      row({ agentId: "c" }),
    ];
    const line = lineOf(rows, NO_SEVERITY);
    expect(line).toContain("findings unreadable for 1 agent");
    expect(line).toContain("last run failed for 1 agent");
  });

  it("does not claim there are no scans when no agent's runs could be read (#535)", () => {
    const rows = [row({ operational: "unreadable", attention: true, lastRunAgeMs: null })];
    expect(lineOf(rows, NO_SEVERITY)).not.toContain("no scans yet");
  });

  it("tones the risk clause as risk and the unreadable clause as attention, the rest muted (#787)", () => {
    const rows = [row({ agentId: "a", operational: "unreadable", attention: true, lastRunAgeMs: null }), row({ agentId: "b" })];
    const parts = accountSummaryParts(rows, { ...NO_SEVERITY, critical: 3, high: 12 });
    expect(toneOf(parts, /3 critical, 12 high findings/)).toBe("risk");
    expect(toneOf(parts, /findings unreadable/)).toBe("attention");
    expect(toneOf(parts, /^2 agents$/)).toBe("muted");
    expect(toneOf(parts, /last scan/)).toBe("muted");
  });
});

describe("problemsFirst", () => {
  it("puts the agents that need something first, worst first, and leaves the rest in order", () => {
    const rows = [
      row({ agentId: "a" }),
      row({ agentId: "b", operational: "stale" }),
      row({ agentId: "c", operational: "pending" }),
      row({ agentId: "d", operational: "failed" }),
    ];
    expect(problemsFirst(rows).map((r) => r.agentId)).toEqual(["d", "b", "a", "c"]);
  });
});

describe("an agent whose runs could not be read (#535)", () => {
  it("is unreadable and needs attention, where one that has not run yet is pending and does not", () => {
    const unreadable = buildAgentHealth(summary({ last_run: null, runs_read_failed: true }), NOW);
    expect(unreadable.operational).toBe("unreadable");
    expect(unreadable.attention).toBe(true);

    const notRunYet = buildAgentHealth(summary({ last_run: null }), NOW);
    expect(notRunYet.operational).toBe("pending");
    expect(notRunYet.attention).toBe(false);
  });

  it("turns the account badge to attention, so a healthy-looking account cannot hide it", () => {
    const rows = [
      buildAgentHealth(summary({ artifact_version: LATEST_ARTIFACT_VERSION }), NOW),
      buildAgentHealth(
        summary({ agent_id: "iam-auditor", artifact_version: LATEST_ARTIFACT_VERSION, last_run: null, runs_read_failed: true }),
        NOW,
      ),
    ];
    expect(rollupAccountBadge(rows)).toBe("attention");
  });
});

describe("buildAgentHealth artifactVersion + upgrade", () => {
  it("carries the bundle version and marks current when it equals latest", () => {
    const row = buildAgentHealth(summary({ artifact_version: LATEST_ARTIFACT_VERSION }), Date.now());
    expect(row.artifactVersion).toBe(LATEST_ARTIFACT_VERSION);
    expect(row.upgradeAvailable).toBe(false);
  });
  it("marks upgradeAvailable when the bundle version is behind latest", () => {
    const row = buildAgentHealth(summary({ artifact_version: "v0.3.0" }), Date.now());
    expect(row.upgradeAvailable).toBe(true);
  });
  it("marks upgradeAvailable for an unknown (pre-C) deployment", () => {
    const row = buildAgentHealth(summary({ artifact_version: null }), Date.now());
    expect(row.artifactVersion).toBeNull();
    expect(row.upgradeAvailable).toBe(true);
  });
  it("does not flag upgrade for an undeployed agent", () => {
    const row = buildAgentHealth(
      summary({ artifact_version: null, lambda: { exists: false, function_name: "opsybots-cost-watchdog" } }),
      Date.now(),
    );
    expect(row.upgradeAvailable).toBe(false);
  });
});

describe("operationalStatus", () => {
  const base = { deployed: true, paused: false, hasRun: true, runStatus: "success" as const, stale: false, readFailed: false };
  it("prioritizes not_deployed > paused > pending > failed > partial > stale > ok", () => {
    expect(operationalStatus({ ...base, deployed: false })).toBe("not_deployed");
    expect(operationalStatus({ ...base, paused: true })).toBe("paused");
    expect(operationalStatus({ ...base, hasRun: false, runStatus: null })).toBe("pending");
    expect(operationalStatus({ ...base, runStatus: "failure" })).toBe("failed");
    expect(operationalStatus({ ...base, runStatus: "partial" })).toBe("partial");
    expect(operationalStatus({ ...base, stale: true })).toBe("stale");
    expect(operationalStatus(base)).toBe("ok");
  });
  it("unreadable outranks every run-derived state and paused, but not not_deployed (#535)", () => {
    // A failed read leaves hasRun false, so it must be decided before pending; and it is a data
    // access problem a paused schedule does not explain. A missing Lambda still wins: that agent
    // is not there at all.
    const unread = { ...base, hasRun: false, runStatus: null, readFailed: true };
    expect(operationalStatus(unread)).toBe("unreadable");
    expect(operationalStatus({ ...unread, paused: true })).toBe("unreadable");
    expect(operationalStatus({ ...unread, deployed: false })).toBe("not_deployed");
  });
  it("paused outranks stale, failed outranks stale", () => {
    expect(operationalStatus({ ...base, paused: true, stale: true })).toBe("paused");
    expect(operationalStatus({ ...base, runStatus: "failure", stale: true })).toBe("failed");
  });
});

describe("findings severity does not affect operational status", () => {
  it("a recent successful run with criticals is still ok", () => {
    const h = buildAgentHealth(
      summary({
        last_run: run({
          run_status: "success",
          summary: { findings_count: 1, severity_counts: { critical: 5, high: 2, medium: 0, low: 0, info: 0 }, headline: "bad" },
        }),
      }),
      NOW,
    );
    expect(h.operational).toBe("ok");
    expect(h.attention).toBe(false);
  });
});

describe("cadenceIntervalMs / shortestEnabledIntervalMs", () => {
  it("maps cadences and rate expressions to milliseconds", () => {
    expect(cadenceIntervalMs("cron(0 13 ? * * *)")).toBe(DAY);
    expect(cadenceIntervalMs("cron(0 13 ? * MON *)")).toBe(7 * DAY);
    expect(cadenceIntervalMs("cron(0 13 1 * ? *)")).toBe(30 * DAY);
    expect(cadenceIntervalMs("rate(2 days)")).toBe(2 * DAY);
    expect(cadenceIntervalMs("rate(6 hours)")).toBe(6 * 3_600_000);
    expect(cadenceIntervalMs("cron(0 13 ? * MON#2 *)")).toBe(7 * DAY); // custom → weekly fallback
    expect(cadenceIntervalMs(null)).toBeNull();
  });
  it("takes the shortest enabled interval and ignores disabled rules", () => {
    const rules = [
      { name: "p-security-scanner-tier1", scheduleExpression: "cron(0 13 ? * * *)", enabled: true },
      { name: "p-security-scanner-full", scheduleExpression: "cron(0 14 ? * MON *)", enabled: true },
    ];
    expect(shortestEnabledIntervalMs(rules)).toBe(DAY);
    expect(shortestEnabledIntervalMs([{ name: "x", scheduleExpression: "cron(0 13 ? * MON *)", enabled: false }])).toBeNull();
  });
});

describe("fleetVersionSummary", () => {
  it("all deployed agents on the same version, no exceptions", () => {
    const rows = [buildAgentHealth(summary({ artifact_version: "v0.14.0" }), NOW), buildAgentHealth(summary({ agent_id: "iam-auditor", artifact_version: "v0.14.0" }), NOW)];
    expect(fleetVersionSummary(rows)).toMatchObject({ version: "v0.14.0", mixed: false, exceptions: [] });
  });
  it("mixed versions: majority is the version, the odd one out is an exception", () => {
    const rows = [
      buildAgentHealth(summary({ agent_id: "cost-watchdog", artifact_version: "v0.14.0" }), NOW),
      buildAgentHealth(summary({ agent_id: "iam-auditor", artifact_version: "v0.14.0" }), NOW),
      buildAgentHealth(summary({ agent_id: "drift-watcher", artifact_version: "v0.13.0" }), NOW),
    ];
    const f = fleetVersionSummary(rows);
    expect(f.mixed).toBe(true);
    expect(f.version).toBe("v0.14.0");
    expect(f.exceptions).toEqual(["drift-watcher"]);
  });
  it("no deployed agents → null version", () => {
    const rows = [buildAgentHealth(summary({ lambda: { exists: false, function_name: "x" } }), NOW)];
    expect(fleetVersionSummary(rows).version).toBeNull();
  });
});


// --- Per-tier views (#310) ---------------------------------------------------------------------
//
// The agent-level lastRunLabel is the newest run of ANY tier, so on security-scanner it reports
// the 10-check daily pass as the agent's coverage while the 17-check weekly pass sits behind it.
// On a security agent that UNDERSTATES risk, which is the wrong direction to be wrong in.

const rule = (name: string, expr: string, enabled = true): AgentRuleView => ({
  name,
  scheduleExpression: expr,
  enabled,
});

const DAILY = "cron(0 13 ? * * *)";
const WEEKLY = "cron(0 14 ? * MON *)";

const TIER_RULES = [
  rule("opsybots-security-scanner-tier1-us-east-1", DAILY),
  rule("opsybots-security-scanner-full-us-east-1", WEEKLY),
];

const runAt = (mode: string, ageMs: number) => ({
  run_started_at: new Date(NOW - ageMs).toISOString(),
  run_status: "success" as const,
  scope: { scan_mode: mode },
  summary: { headline: `x (${mode})` },
});

/**
 * "unknown" does not mean current. A deployment made before the version env existed has no
 * ARTIFACT_VERSION at all, and a version that is not a CFN ArtifactVersion (a tag such as
 * "git-97bf644") cannot be compared to LATEST_ARTIFACT_VERSION. Both read unknown and both are told
 * to upgrade, because the CloudFormation template is the only way an account is deployed. Reading
 * unknown as current would hide a deployment that really is stale.
 */
describe("an unknown version claims an upgrade", () => {
  it("claims an upgrade for a version that is not a CFN ArtifactVersion", () => {
    const row = buildAgentHealth(summary({ artifact_version: "git-97bf644" }), NOW);
    expect(row.upgradeAvailable).toBe(true);
  });

  it("raises the account badge to upgrade for it", () => {
    const rows = [buildAgentHealth(summary({ artifact_version: "git-97bf644" }), NOW)];
    expect(rollupAccountBadge(rows)).toBe("upgrade");
  });

  it("reports the fleet as upgradeable", () => {
    const rows = [
      buildAgentHealth(summary({ agent_id: "cost-watchdog", artifact_version: "git-97bf644" }), NOW),
      buildAgentHealth(summary({ agent_id: "iam-auditor", artifact_version: "git-97bf644" }), NOW),
    ];
    expect(fleetVersionSummary(rows).upgradeAvailable).toBe(true);
  });
});
