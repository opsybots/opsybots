// SPDX-License-Identifier: Apache-2.0
/**
 * Rolls up AgentRun.contract_violations across runs in a findings bucket.
 *
 * shared/opsybots_agents/src/opsybots_agents/output_contract.py validates and repairs each
 * agent's Bedrock review output and records per-rule fired counts on the run document. That
 * field is surfaced today only one run at a time on /agents/[id]/runs/[run_id]: nothing
 * in the dashboard rolls it up, because the run documents live in each customer's own S3 bucket. This
 * script is the roll-up: point it at a bucket (the dashboard's own or a connected
 * account's, via an assumed reader role) and it prints per-agent rates so the bounds in
 * output_contract.py can actually be calibrated against real runs. See the contract-violations
 * calibration runbook.
 *
 * Reads only the header tier (fetchRunHeaders): contract_violations and summary.findings_count
 * both live there, so findings[] is never parsed.
 *
 * No control-plane database coupling on purpose: credentials are ambient by default, or an
 * explicit --role-arn/--external-id pair assumed directly via STS. Reaching into Postgres for
 * a connected account's encrypted ExternalId would make this script need a database connection
 * to do a job that is fundamentally "read some S3 objects and count fields."
 */
import "dotenv/config";
import { fromTemporaryCredentials } from "@aws-sdk/credential-providers";
import { clientsFor, type AccountContext } from "@/lib/aws/client";
import { listAgentIds, listRunKeys, fetchRunHeaders, type RunKeyMeta } from "@/lib/aws/s3";
import { config } from "@/lib/config";
import type { RunHeader } from "@/lib/schema/findings";

// threat-scanner's LLM review is capped to the top-N candidates by severity (Bedrock times out
// past this on noisy accounts), so an unreviewed candidate can never violate anything. Using
// the raw findings_count as its denominator would understate its rates on exactly the noisy
// accounts that matter most. Source: agents/threat-scanner/src/threat_scanner/agent.py
// `_LLM_REVIEW_CAP`. Hardcoded here (not imported) because this is a TypeScript tool reading a
// Python constant; if that constant ever moves, this comment is the pointer back to it.
export const THREAT_SCANNER_LLM_REVIEW_CAP = 40;

type RuleKind = "per-finding" | "per-run";

// The twelve rules output_contract.py can fire, in the order the calibration runbook's table
// presents them. Mirrors CONTRACT_RULES in output_contract.py, which is the enumeration; the
// "RULE_KIND against the Python contract" tests read that list directly so the two cannot drift.
// A rule key found in real data that is NOT in this map is a sign the contract
// grew a new rule this script does not know about yet, so aggregation refuses to guess which
// denominator it belongs to (see aggregateContractViolations below) rather than silently
// misclassifying it.
export const RULE_KIND: Record<string, RuleKind> = {
  "severity-out-of-band": "per-finding",
  "severity-above-ceiling": "per-finding",
  "severity-above-finding-ceiling": "per-finding",
  "unknown-finding-id": "per-finding",
  "finding-dropped": "per-finding",
  "severity-pinned-finding": "per-finding",
  "tag-not-normalized": "per-finding",
  "narrative-numeric-claim": "per-run",
  "narrative-count": "per-run",
  "narrative-em-dash": "per-run",
  // Per-finding, unlike their narrative counterparts: the narrative is one string per run, while
  // recommendation_summary is checked once for every finding the model reviewed.
  "recommendation-numeric-claim": "per-finding",
  "recommendation-em-dash": "per-finding",
  // Per-finding (audit_resource_ids counts offending FINDINGS, one per finding at most). This one
  // comes from resource_audit.py, not output_contract.py: AgentRun's validator merges it in at
  // construction for every run. Without it here, the script would crash on the first run whose
  // findings trip it and look clean on every other.
  "resource-ids-foreign-service": "per-finding",
};

const RULE_ORDER = Object.keys(RULE_KIND);

/** The reviewed-finding count for one run: findings_count, capped for threat-scanner. */
function reviewedFindingCount(agentId: string, run: RunHeader): number {
  const count = run.summary.findings_count;
  return agentId === "threat-scanner" ? Math.min(count, THREAT_SCANNER_LLM_REVIEW_CAP) : count;
}

function formatRuleCell(kind: RuleKind, count: number, denominator: number): string {
  if (kind === "per-run") return `${count}/${denominator} runs`;
  if (denominator === 0) return `${count}/0 (n/a)`;
  return `${count}/${denominator} (${((count / denominator) * 100).toFixed(2)}%)`;
}

export interface RuleRow {
  rule: string;
  kind: RuleKind;
  count: number;
  denominator: number;
  cell: string;
}

export interface AgentContractSummary {
  agentId: string;
  /** Qualifying runs included (contract_violations non-null), NOT every run read. */
  runCount: number;
  /** Sum of reviewed-finding counts across those runs (the per-finding denominator). */
  reviewedFindings: number;
  rules: RuleRow[];
}

export interface ContractViolationsSummary {
  agents: AgentContractSummary[];
  /** Runs excluded because contract_violations was null/absent (no model review to check). */
  skippedNullRuns: number;
  /** Every run handed to the aggregator, qualifying or not. */
  totalRunsSeen: number;
}

/**
 * Pure aggregation core. Takes every run header read (any mix of agents), returns the
 * per-agent calibration summary. The CLI below is a thin wrapper: fetch headers, call this,
 * print the result.
 *
 * THE PROPERTY THIS FUNCTION EXISTS TO PROTECT: unknown-finding-id / severity-out-of-band /
 * severity-above-ceiling / tag-not-normalized count PER FINDING (denominator = reviewed
 * findings, summed across included runs). narrative-numeric-claim / narrative-count /
 * narrative-em-dash are capped at 1 PER RUN (denominator = included run count). Conflating the
 * two denominators makes every rate meaningless, so RULE_KIND is the single place that decides
 * which denominator a rule uses, and an unrecognized rule key is a hard error rather than a guess.
 *
 * A run whose contract_violations is null (or absent: pre-v0.16.0 runs, a Bedrock fallback, a
 * --no-llm run) means there was no review to check, and is excluded from BOTH denominators. A
 * run whose contract_violations is {} means the contract ran and found nothing, and IS included
 * in both (it contributes to the run count and the reviewed-finding count, just with zero
 * violations). `== null` (not `===`) is deliberate: it also catches the field being entirely
 * absent from the JSON, which is how every run written before contract_violations existed reads.
 */
export function aggregateContractViolations(runs: RunHeader[]): ContractViolationsSummary {
  let skippedNullRuns = 0;
  const byAgent = new Map<string, RunHeader[]>();

  for (const run of runs) {
    if (run.contract_violations == null) {
      skippedNullRuns++;
      continue;
    }
    const list = byAgent.get(run.agent_id);
    if (list) list.push(run);
    else byAgent.set(run.agent_id, [run]);
  }

  const agents: AgentContractSummary[] = [];
  for (const [agentId, agentRuns] of byAgent) {
    const reviewedFindings = agentRuns.reduce(
      (sum, r) => sum + reviewedFindingCount(agentId, r),
      0,
    );
    const runCount = agentRuns.length;

    const counts = new Map<string, number>();
    for (const r of agentRuns) {
      for (const [rule, n] of Object.entries(r.contract_violations ?? {})) {
        if (!(rule in RULE_KIND)) {
          throw new Error(
            `contract-violations: unrecognized rule "${rule}" on ${agentId} run ${r.run_id}. ` +
              "output_contract.py grew a rule this script does not know the denominator for. " +
              "Add it to RULE_KIND in scripts/contract-violations.ts before trusting any rate here.",
          );
        }
        counts.set(rule, (counts.get(rule) ?? 0) + n);
      }
    }

    const rules: RuleRow[] = RULE_ORDER.map((rule) => {
      const kind = RULE_KIND[rule]!;
      const count = counts.get(rule) ?? 0;
      const denominator = kind === "per-finding" ? reviewedFindings : runCount;
      return { rule, kind, count, denominator, cell: formatRuleCell(kind, count, denominator) };
    });

    agents.push({ agentId, runCount, reviewedFindings, rules });
  }

  agents.sort((a, b) => a.agentId.localeCompare(b.agentId));

  return { agents, skippedNullRuns, totalRunsSeen: runs.length };
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  if (i < 0) return undefined;
  const value = process.argv[i + 1];
  return value === undefined || value.startsWith("--") ? undefined : value;
}
function flag(name: string): boolean {
  return process.argv.includes(`--${name}`);
}

function printUsage(): void {
  console.log(`Usage: pnpm contract:violations --bucket <name> [options]

Rolls up AgentRun.contract_violations across runs in an agent findings bucket into per-agent,
per-rule rates. Reads the header tier only (no findings[] parsing).

Required:
  --bucket <name>      S3 findings bucket to read, e.g. <prefix>-agent-findings

Options:
  --region <region>    AWS region (default: ${config.region})
  --since YYYY-MM-DD    Only include runs whose year=/month=/day= key partition is >= this date
  --agent <id>          Restrict to one agent id (default: every agent id found in the bucket)
  --role-arn <arn>      Assume this role via STS instead of using ambient credentials
                         (a connected account's <prefix>-dashboard-reader role)
  --external-id <id>    ExternalId for --role-arn (ignored without --role-arn)
  --json                Print the summary as JSON instead of a table
  --help                Show this message

Examples:
  # The dashboard's own account, ambient credentials (AWS_PROFILE=<profile>)
  pnpm contract:violations --bucket <prefix>-agent-findings --since 2026-07-01

  # A connected account, via its reader role (role name = <resource_prefix>-dashboard-reader)
  pnpm contract:violations --bucket <prefix>-agent-findings --region us-east-1 \\
    --role-arn arn:aws:iam::<account-id>:role/<prefix>-dashboard-reader \\
    --external-id <externalId>
`);
}

function buildContext(opts: {
  bucket: string;
  region: string;
  roleArn?: string;
  externalId?: string;
}): AccountContext {
  const credentials = opts.roleArn
    ? fromTemporaryCredentials({
        params: {
          RoleArn: opts.roleArn,
          RoleSessionName: "opsybots-contract-violations",
          ExternalId: opts.externalId,
          DurationSeconds: 900,
        },
      })
    : undefined;
  return {
    accountId: null,
    label: opts.roleArn ?? "ambient",
    region: opts.region,
    resourcePrefix: config.resourcePrefix,
    bucket: opts.bucket,
    clients: clientsFor({ region: opts.region, credentials }),
  };
}

function partitionDate(k: RunKeyMeta): string {
  return `${k.year}-${k.month}-${k.day}`;
}

// Bounds the number of run BODIES fetched per agent, applied after --since already narrowed
// the key list by partition date. listRunKeys itself always lists the full prefix (cheap key
// metadata only) before this slices it, so raising this only costs extra GetObject calls, not
// extra ListObjectsV2 pages. 1000 comfortably covers years of even a daily-tier agent.
const RUN_KEY_LIMIT = 1000;

async function loadRunHeaders(opts: {
  ctx: AccountContext;
  agent?: string;
  since?: string;
}): Promise<RunHeader[]> {
  const agentIds = opts.agent ? [opts.agent] : await listAgentIds(opts.ctx);
  const headers: RunHeader[] = [];
  for (const agentId of agentIds) {
    const keys = await listRunKeys(agentId, RUN_KEY_LIMIT, opts.ctx);
    const filtered = opts.since ? keys.filter((k) => partitionDate(k) >= opts.since!) : keys;
    if (filtered.length === 0) continue;
    headers.push(...(await fetchRunHeaders(filtered.map((k) => k.key), opts.ctx)));
  }
  return headers;
}

function printSummary(summary: ContractViolationsSummary, json: boolean): void {
  if (json) {
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  if (summary.agents.length === 0) {
    console.log(
      summary.totalRunsSeen === 0
        ? "No runs found for the given bucket/agent/--since filter."
        : `No qualifying runs: contract_violations was null on all ${summary.totalRunsSeen} run(s) read ` +
            "(Bedrock fallback, --no-llm, or pre-v0.16.0). Nothing to calibrate from yet.",
    );
    return;
  }

  const rows = summary.agents.map((a) => {
    const row: Record<string, string | number> = {
      agent: a.agentId,
      runs: a.runCount,
      "reviewed findings": a.reviewedFindings,
    };
    for (const r of a.rules) row[r.rule] = r.cell;
    return row;
  });
  console.table(rows);

  console.log(
    `\n${summary.skippedNullRuns} of ${summary.totalRunsSeen} run(s) read had a null ` +
      "contract_violations (no model review to check) and were excluded from every denominator above.",
  );
}

async function main(): Promise<void> {
  if (flag("help") || flag("h")) {
    printUsage();
    return;
  }

  const bucket = arg("bucket");
  if (!bucket) {
    console.error("Error: --bucket is required.\n");
    printUsage();
    process.exitCode = 1;
    return;
  }

  const roleArn = arg("role-arn");
  const externalId = arg("external-id");
  if (externalId && !roleArn) {
    console.error("Error: --external-id has no effect without --role-arn.");
    process.exitCode = 1;
    return;
  }

  const since = arg("since");
  if (since && !/^\d{4}-\d{2}-\d{2}$/.test(since)) {
    console.error(`Error: --since must be YYYY-MM-DD, got "${since}".`);
    process.exitCode = 1;
    return;
  }

  const ctx = buildContext({
    bucket,
    region: arg("region") ?? config.region,
    roleArn,
    externalId,
  });

  const headers = await loadRunHeaders({ ctx, agent: arg("agent"), since });
  const summary = aggregateContractViolations(headers);
  printSummary(summary, flag("json"));
}

const isMain =
  process.argv[1] !== undefined && process.argv[1].endsWith("contract-violations.ts");
if (isMain) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  });
}
