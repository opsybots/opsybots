// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildHistogram, summaryFromHistogram } from "@/lib/findings-histogram";
import { applyFilters, summarize, type AggregatedFinding, type FindingFilters } from "@/lib/all-findings";
import type { Severity, ActionType } from "@/lib/schema/findings";

function mk(
  i: number,
  agentId: string,
  region: string,
  severity: Severity,
  suppressed: boolean,
  action_type: ActionType,
): AggregatedFinding {
  return {
    finding_id: `f-${i}`,
    runId: "run-1",
    severity,
    title: `t-${i}`,
    description: "d",
    resource: { type: "aws:s3:bucket", ids: [`r-${i}`], region, total_count: 1 },
    evidence: {},
    recommendation: {
      summary: "s",
      estimated_impact_usd_monthly: null,
      confidence: "high",
      action_type,
    },
    tags: [],
    metadata: suppressed ? { suppressed: true } : null,
    agentId,
    agentName: agentId,
    pillarId: null,
    region,
  } as AggregatedFinding;
}

// A corpus with UNEVEN counts across every dimension. If each combination yielded the same
// number, the exactness test below would pass no matter what buildHistogram did.
const AGENTS = ["security-scanner", "cost-watchdog", "threat-scanner"];
const REGIONS = ["us-east-1", "eu-west-1"];
const SEVS: Severity[] = ["critical", "high", "medium", "low", "info"];
const ACTIONS: ActionType[] = ["manual_review", "auto_remediable", "informational"];

const complete: AggregatedFinding[] = [];
let n = 0;
for (const [ai, agent] of AGENTS.entries()) {
  for (const [ri, region] of REGIONS.entries()) {
    for (const [si, sev] of SEVS.entries()) {
      for (const [ti, action] of ACTIONS.entries()) {
        // Deliberately uneven multiplicity, and only some cells are suppressed.
        //
        // A count can be 0, on purpose. With every count at least 1, "is not degenerate"
        // (min === 0) would be unreachable: the "focus: actionable" filter only ever removes the
        // informational (ti=2) cell, and ti*5 ≡ ti (mod 4) makes the ti=0 and ti=1 count-residues
        // always adjacent, so they can never both collapse to a fully-suppressible {0,1} count.
        const count = (ai + ri * 2 + si * 3 + ti * 5) % 4;
        for (let k = 0; k < count; k++) {
          complete.push(mk(n++, agent, region, sev, (ai + si + k) % 5 === 0, action));
        }
      }
    }
  }
}

const MATRIX: FindingFilters[] = [];
for (const agent of [undefined, ...AGENTS]) {
  for (const region of [undefined, ...REGIONS]) {
    for (const severity of [undefined, ...SEVS]) {
      for (const showSuppressed of [false, true]) {
        for (const focus of [undefined, "actionable" as const]) {
          for (const hideInfo of [false, true]) {
            MATRIX.push({ agent, region, severity, showSuppressed, focus, hideInfo });
          }
        }
      }
    }
  }
}

describe("the exactness corpus", () => {
  it("is not degenerate", () => {
    const totals = new Set(MATRIX.map((f) => applyFilters(complete, f).length));
    expect(totals.size).toBeGreaterThan(10);
    expect(Math.min(...totals)).toBe(0);
    expect(Math.max(...totals)).toBeGreaterThan(100);
  });
});

describe("summaryFromHistogram", () => {
  it("equals summarize(applyFilters(completeSet)) for every filter combination", () => {
    const h = buildHistogram(complete);
    for (const f of MATRIX) {
      expect(summaryFromHistogram(h, f)).toEqual(summarize(applyFilters(complete, f)));
    }
  });

  // Both are stored as info, and only the second is one: a cell keyed on the stored severity alone
  // would count the first as informational too.
  it("keeps a finding whose acceptance was removed apart from an informational one", () => {
    const reopened = mk(1, "a", "r", "info", false, "manual_review");
    reopened.metadata = { suppression: { original_severity: "high" } };
    const set = [reopened, mk(2, "a", "r", "info", false, "manual_review")];
    const hidden: FindingFilters = { showSuppressed: false, hideInfo: true };
    expect(applyFilters(set, hidden)).toEqual([reopened]);
    expect(summaryFromHistogram(buildHistogram(set), hidden)).toEqual(summarize([reopened]));
    expect(summaryFromHistogram(buildHistogram(set), { showSuppressed: false }).informational).toBe(1);
  });

  it("stays small: cells are bounded by distinct tuples, not by findings", () => {
    const h = buildHistogram(complete);
    expect(h.cells.length).toBeLessThanOrEqual(
      AGENTS.length * REGIONS.length * SEVS.length * ACTIONS.length * 2,
    );
    expect(h.cells.length).toBeLessThan(complete.length);
  });

  it("is empty-safe", () => {
    const h = buildHistogram([]);
    expect(summaryFromHistogram(h, { showSuppressed: false })).toEqual({
      total: 0,
      informational: 0,
      severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      agentCount: 0,
      regionCount: 0,
    });
  });
});
