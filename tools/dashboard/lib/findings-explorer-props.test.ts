// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildExplorerProps } from "@/lib/findings-explorer-props";
import { FINDINGS_PAGE_CAP } from "@/lib/findings-slice";
import { summaryFromHistogram } from "@/lib/findings-histogram";
import { isSuppressionPending } from "@/lib/findings";
import { aggregateFindings, type AggregatedFinding, type AgentRef } from "@/lib/all-findings";
import { findingsForPractice } from "@/lib/practices";
import type { GeneratedPractice } from "@/lib/practices.generated";
import type { Severity } from "@/lib/schema/findings";

/**
 * The corpus is three homogeneous-severity groups, each its own agent + region, so every row's
 * position in the sort (severity, then agent display name, then title, then finding_id -- see
 * `compareFindings` in lib/all-findings.ts) is exact rather than approximate:
 *
 *   1. cost-watchdog  / us-east-1      / all "critical"  -- sorts first
 *   2. threat-scanner / eu-west-1      / all "high"       -- sorts second, straddles the cap
 *   3. iam-auditor    / ap-southeast-2 / all "medium"     -- sorts third, i.e. LAST
 *
 * Group sizes: group 1 (1000) fills rows 0-999; group 2 (1050) fills rows 1000-2049. So
 * FINDINGS_PAGE_CAP (2000) lands exactly inside group 2 (2000 kept, 50 spill past the cap).
 * Group 3 (20) then falls entirely at rows 2050-2069 -- past the cap in full. Its agent
 * (iam-auditor), its region (ap-southeast-2) and its severity (medium) therefore cannot appear
 * anywhere in `rows`, only in the complete set `facets`/`histogram` are built from.
 *
 * That is the gap this corpus exists to close: the previous version had every agent, region
 * and severity resolved within roughly the first 950 of 2500 rows, so deriving facets from the
 * capped rows instead of the complete set (the #184 bug) passed the old assertion identically.
 */
const GROUP1_CRITICAL = 1000; // cost-watchdog, us-east-1 -- entirely within the cap
const GROUP2_HIGH = 1050; // threat-scanner, eu-west-1 -- straddles the cap (1000 in, 50 out)
const GROUP3_MEDIUM = 20; // iam-auditor, ap-southeast-2 -- entirely PAST the cap

const TOTAL = GROUP1_CRITICAL + GROUP2_HIGH + GROUP3_MEDIUM;

function mkRef(
  agentId: string,
  region: string,
  severity: Severity,
  n: number,
  offset: number,
): AgentRef {
  return {
    agentId,
    run: {
      schema_version: "1.0",
      agent_id: agentId,
      agent_version: "1.0.0",
      run_id: `run-${region}`,
      run_started_at: "2026-07-29T00:00:00Z",
      run_completed_at: "2026-07-29T00:05:00Z",
      run_status: "success",
      scope: { aws_account_id: "1", aws_region: region, environment: "prod" },
      summary: {
        findings_count: n,
        severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        headline: "h",
      },
      metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
      findings: Array.from({ length: n }, (_, i) => ({
        finding_id: `f-${offset + i}`,
        severity,
        title: `Finding ${offset + i}`,
        description: "d",
        resource: { type: "aws:s3:bucket", ids: [`r-${offset + i}`], region, total_count: 1 },
        evidence: {},
        recommendation: {
          summary: "s",
          estimated_impact_usd_monthly: null,
          confidence: "high" as const,
          action_type: "manual_review" as const,
        },
        tags: [],
        metadata: null,
      })),
    },
  };
}

const complete: AggregatedFinding[] = aggregateFindings([
  mkRef("cost-watchdog", "us-east-1", "critical", GROUP1_CRITICAL, 0),
  mkRef("threat-scanner", "eu-west-1", "high", GROUP2_HIGH, GROUP1_CRITICAL),
  mkRef("iam-auditor", "ap-southeast-2", "medium", GROUP3_MEDIUM, GROUP1_CRITICAL + GROUP2_HIGH),
]);

describe("buildExplorerProps", () => {
  it("caps the rows", () => {
    expect(complete.length).toBe(TOTAL);
    expect(TOTAL).toBeGreaterThan(FINDINGS_PAGE_CAP);
    expect(buildExplorerProps(complete).rows).toHaveLength(FINDINGS_PAGE_CAP);
  });

  // THE assertion this test exists for: `pendingCount` must be counted over the
  // COMPLETE set, not the capped `rows`. index 0 (cost-watchdog / critical) sorts well within the
  // cap; the last index (iam-auditor / medium, per the corpus comment above) sorts entirely past
  // it. A count taken off `rows` would only ever see the first and silently miss the second.
  it("counts pending suppressions over the complete set, including ones past the cap", () => {
    const withPending: AggregatedFinding[] = complete.map((f, i) =>
      i === 0 || i === complete.length - 1
        ? { ...f, metadata: { suppression_pending: true } }
        : f,
    );

    const { rows, pendingCount } = buildExplorerProps(withPending);

    expect(rows.some((r) => r.agentId === "iam-auditor")).toBe(false); // still past the cap
    expect(rows.filter(isSuppressionPending)).toHaveLength(1); // only the in-cap one is visible
    expect(pendingCount).toBe(2); // but the true count over the complete set is 2
  });

  it("builds facets from the complete set, including options past the cap", () => {
    const { facets, rows } = buildExplorerProps(complete);

    // All three agents/regions/severities are in the facets, including iam-auditor's group,
    // even though (per the corpus comment above) every one of its rows sorts past the cap.
    expect(facets.agents.map((a) => a.id).sort()).toEqual([
      "cost-watchdog",
      "iam-auditor",
      "threat-scanner",
    ]);
    expect(facets.regions).toEqual(["ap-southeast-2", "eu-west-1", "us-east-1"]);
    expect(facets.severities).toEqual(["critical", "high", "medium"]);

    // The half that makes the above meaningful: iam-auditor / ap-southeast-2 / medium are
    // provably ABSENT from the capped rows. Without this, the facets assertions above would
    // pass identically whether facets were built from `complete` or from `rows`, which is
    // exactly the #184 bug this test exists to catch.
    expect(rows.some((r) => r.agentId === "iam-auditor")).toBe(false);
    expect(rows.some((r) => r.region === "ap-southeast-2")).toBe(false);
    expect(rows.some((r) => r.severity === "medium")).toBe(false);
  });

  it("builds a histogram that counts the complete set", () => {
    const { histogram } = buildExplorerProps(complete);
    expect(summaryFromHistogram(histogram, { showSuppressed: false }).total).toBe(TOTAL);
  });

  it("ships rows that carry no expanded detail", () => {
    const r = buildExplorerProps(complete).rows[0] as unknown as Record<string, unknown>;
    for (const dropped of ["description", "evidence", "tags", "pillarId"]) {
      expect(r).not.toHaveProperty(dropped);
    }
  });
});

// The "View the findings behind this" practice-row link scopes
// /findings via findingsForPractice BEFORE buildExplorerProps runs (see the page). This pins that
// the two stay in lockstep the way buildExplorerProps already guarantees for every other caller:
// the histogram and the row list it hands the explorer both describe the SAME (scoped) array, so
// there is no way for the summary bar to count something the list is hiding.
describe("buildExplorerProps over a practice-scoped set", () => {
  const CATALOG: GeneratedPractice[] = [
    {
      id: "cloudtrail-all-regions",
      label: "CloudTrail is recording in every region",
      why: "w",
      pillarId: "security",
      checks: [{ agent: "security-scanner", check: "cloudtrail_posture" }],
      references: [],
    },
  ];

  function tagged(agentId: string, check: string, n: number, offset: number): AgentRef {
    return {
      agentId,
      run: {
        schema_version: "1.0",
        agent_id: agentId,
        agent_version: "1.0.0",
        run_id: "run-1",
        run_started_at: "2026-07-29T00:00:00Z",
        run_completed_at: "2026-07-29T00:05:00Z",
        run_status: "success",
        scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
        summary: {
          findings_count: n,
          severity_counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
          headline: "h",
        },
        metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
        findings: Array.from({ length: n }, (_, i) => ({
          finding_id: `${agentId}-${check}-${offset + i}`,
          severity: "high" as const,
          title: `t-${offset + i}`,
          description: "d",
          resource: { type: "aws:s3:bucket", ids: [`r-${offset + i}`], region: "us-east-1", total_count: 1 },
          evidence: {},
          recommendation: {
            summary: "s",
            estimated_impact_usd_monthly: null,
            confidence: "high" as const,
            action_type: "manual_review" as const,
          },
          tags: [`check:${check}`],
          metadata: null,
        })),
      },
    };
  }

  // Backing check for the practice, plus TWO other kinds of noise: a different check on the
  // SAME agent, and the SAME check name on a DIFFERENT agent (must not cross-match).
  const wholeAccount = aggregateFindings([
    tagged("security-scanner", "cloudtrail_posture", 5, 0),
    tagged("security-scanner", "guardduty_enabled", 3, 100),
    tagged("iam-auditor", "cloudtrail_posture", 2, 200),
  ]);

  it("scopes the histogram to exactly the practice's backing findings, matching the rows", () => {
    const scoped = findingsForPractice(wholeAccount, "cloudtrail-all-regions", CATALOG);
    expect(scoped).toHaveLength(5);

    const { rows, histogram } = buildExplorerProps(scoped);
    expect(rows).toHaveLength(5);
    // The two other backing-check/agent combinations never leaked into the scoped set at all,
    // so the histogram (built ONLY from `scoped`) cannot count them either.
    expect(summaryFromHistogram(histogram, { showSuppressed: false }).total).toBe(5);
    expect(rows.every((r) => r.agentId === "security-scanner")).toBe(true);
  });

  it("counts the account-wide total when no practice filter is applied", () => {
    const { histogram } = buildExplorerProps(wholeAccount);
    expect(summaryFromHistogram(histogram, { showSuppressed: false }).total).toBe(10);
  });
});
