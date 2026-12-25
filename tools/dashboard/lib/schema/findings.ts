// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";
import { countsByName, listOf, listOfText } from "./lists";

// Mirrors shared/opsybots_agents/src/opsybots_agents/schema.py (v1.0).
// If the pydantic schema changes upstream, update this file to match.

export const Severity = z.enum(["critical", "high", "medium", "low", "info"]);
export type Severity = z.infer<typeof Severity>;

export const RunStatus = z.enum(["success", "partial", "failure"]);
export type RunStatus = z.infer<typeof RunStatus>;

export const ActionType = z.enum(["manual_review", "auto_remediable", "informational"]);
export type ActionType = z.infer<typeof ActionType>;

export const Confidence = z.enum(["high", "medium", "low"]);

export const Resource = z.object({
  type: z.string(),
  ids: listOfText(10_000),
  region: z.string().nullable().optional(),
  // How many resources the scanner found, before its id cap. Optional because every run
  // document written before #226 lacks it, and the dashboard reads historical runs forever.
  total_count: z.number().nullable().optional(),
});

export const Evidence = z.object({
  query: z.string().nullable().optional(),
  raw: z.unknown().nullable().optional(),
  s3_ref: z.string().nullable().optional(),
});

export const Recommendation = z.object({
  summary: z.string(),
  estimated_impact_usd_monthly: z.number().nullable().optional(),
  confidence: Confidence,
  action_type: ActionType,
});

export const Finding = z.object({
  finding_id: z.string(),
  severity: Severity,
  title: z.string(),
  description: z.string(),
  resource: Resource,
  evidence: Evidence,
  recommendation: Recommendation,
  tags: listOfText(1_000).default([]),
  metadata: z.record(z.string(), z.unknown()).nullable().optional(),
});
export type Finding = z.infer<typeof Finding>;

export const Scope = z.object({
  aws_account_id: z.string(),
  aws_region: z.string(),
  environment: z.string(),
  /**
   * HISTORICAL. Which subset of the agent's checks a run covered (#310). Mirrors
   * `Scope.scan_mode` in `shared/opsybots_agents/schema.py`.
   *
   * NO agent writes this any more: security-scanner was the only one that ever did, and #359
   * removed its tier split, so every run written since carries null. It is kept because runs
   * stored by older versions DO carry "tier1" or "full" and must still parse, and because the field is
   * part of the v1.0 output contract. Nothing reads it: the code that did (`scanModeOf`,
   * `lib/fleet/tier-runs.ts`) went with the tiers.
   *
   * `.optional()` also keeps pre-#310 documents parsing, so do not tighten it away. If you ever
   * need this to mean something again, read the note on `AGENT_SCAN_MODES` in
   * `lib/agent-scan-modes.test.ts` first: the read path is why the tiers were removed.
   */
  scan_mode: z.string().nullable().optional(),
});

export const SeverityCounts = z.object({
  critical: z.number().int().default(0),
  high: z.number().int().default(0),
  medium: z.number().int().default(0),
  low: z.number().int().default(0),
  info: z.number().int().default(0),
});
export type SeverityCounts = z.infer<typeof SeverityCounts>;

export const RunSummary = z.object({
  findings_count: z.number().int(),
  severity_counts: SeverityCounts,
  headline: z.string(),
});

export const RunMetrics = z.object({
  tokens_input: z.number().int(),
  tokens_output: z.number().int(),
  model_cost_usd: z.number(),
  duration_seconds: z.number(),
  // Provenance. Absent on every run written before 2026-08-29; absent means unknown, so render
  // it as unknown rather than substituting a region. Mirrors schema.py RunMetrics.
  model_id: z.string().nullable().optional(),
  inference_region: z.string().nullable().optional(),
  llm_status: z.enum(["reviewed", "fallback", "disabled"]).nullable().optional(),
});

// Mirrors schema.py CheckResult. What one planned scan did, so a reader can tell a pass from a
// check that never ran. error_kind is the exception CLASS name, never its message.
export const CheckResult = z.object({
  name: z.string(),
  status: z.enum(["pass", "fail", "accepted", "error"]),
  findings_count: z.number().int().default(0),
  worst_severity: Severity.nullable().optional(),
  error_kind: z.string().nullable().optional(),
  // IAM action -> resources the scan was refused. Absent or null means the run predates the field:
  // unknown, never zero. `{}` means nothing was refused. Status stays the four values above, so an
  // older dashboard still parses a run carrying this.
  unread: countsByName.nullable().optional(),
});
export type CheckResult = z.infer<typeof CheckResult>;

export const AgentRun = z.object({
  schema_version: z.literal("1.0"),
  agent_id: z.string(),
  agent_version: z.string(),
  run_id: z.string(),
  run_started_at: z.string(),
  run_completed_at: z.string(),
  run_status: RunStatus,
  run_error: z.string().nullable().optional(),
  contract_violations: countsByName.nullable().optional(),
  // Absent means the run predates the field, so the answer is UNKNOWN; [] means the agent has no
  // scan plan (drift-watcher). Never read absent as "nothing passed" or as "everything passed".
  checks: listOf(CheckResult, 1_000).nullable().optional(),
  scope: Scope,
  summary: RunSummary,
  metrics: RunMetrics,
  findings: listOf(Finding, 10_000),
});
export type AgentRun = z.infer<typeof AgentRun>;

/**
 * A run document without its findings array. Derived with `.omit()` rather than hand-written
 * so it cannot drift from AgentRun: this file is already a hand-maintained mirror of the
 * pydantic schema, and a second hand-written copy would be a second thing to keep in step.
 *
 * Zod object parsing walks the declared shape, not the input, so omitting the key skips the
 * array entirely rather than merely stripping it from the output. Measured in ISOLATION on a
 * single 1.93 MB run of 1500 findings: 5.8 ms/doc full, 2.3 ms/doc header, 2.4 ms/doc for bare
 * JSON.parse. These are single-document numbers on an idle machine, not a load-bearing budget.
 * Under the realistic concurrency `scripts/bench-read-path.ts` exercises (see the "4-region
 * noisy" scenario in the dashboard read-cost baseline plan, cpuMs
 * 2380 / wallMs 1301 over 135 fetches), the full tier costs about 17.6 ms/doc of CPU and about
 * 9.6 ms/doc of wall time, materially more than the isolated number above. The script now drives
 * a header-tier variant over that same corpus too (roughly 6.8 ms/doc of CPU on the noisy
 * scenario), so both tiers have been measured under concurrency; see that document's "After
 * (Task 10)" section for the current comparison rather than a number restated here, which would
 * only go stale again.
 */
export const RunHeader = AgentRun.omit({ findings: true });
export type RunHeader = z.infer<typeof RunHeader>;
