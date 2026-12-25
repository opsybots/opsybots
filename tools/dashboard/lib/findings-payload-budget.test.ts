// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { projectSlim, FINDINGS_PAGE_CAP } from "@/lib/findings-slice";
import type { AggregatedFinding } from "@/lib/all-findings";

// FindingsList reaches SlimFindingRow, which imports the server actions module, and from there
// @/lib/tenancy/request-context and the tenancy database. Mocking at the boundary is the
// established pattern here (24 existing test files do it) and keeps this a payload measurement
// rather than a tenancy integration test.
vi.mock("@/app/(app)/findings/actions", () => ({ getFindingDetail: vi.fn() }));
vi.mock("@/app/(app)/agents/[agent_id]/suppressions/actions", () => ({ addSuppression: vi.fn() }));

const { FindingsList } = await import("@/components/findings-list");

// A typical threat-scanner finding, which was 948 bytes on the wire as a full finding.
function realistic(i: number): AggregatedFinding {
  return {
    finding_id: `threat-cve-${i}-abc1234567`,
    runId: "01KX1ZK41MQ7CYCNZ0WN5JCS1G",
    severity: i % 3 === 0 ? "critical" : "high",
    title: `Critical vulnerability: CVE-2026-${1000 + i} in openssl (libssl3)`,
    description: "d".repeat(420),
    resource: {
      type: "aws:inspector2:finding",
      ids: [
        `arn:aws:ecs:us-east-1:123456789012:task/prod/0123456789abcdef${i}`,
        `arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcd${i}`,
        `arn:aws:lambda:us-east-1:123456789012:function:orders-api-${i}`,
        `arn:aws:ecr:us-east-1:123456789012:repository/api-${i}`,
      ],
      region: "us-east-1",
      total_count: 47,
    },
    evidence: {
      query: "inspector2.list_findings(findingStatus=ACTIVE)",
      raw: { cve: "x", n: i },
      s3_ref: null,
    },
    recommendation: {
      summary: "s".repeat(180),
      estimated_impact_usd_monthly: null,
      confidence: "high",
      action_type: "manual_review",
    },
    tags: ["inspector", "vulnerability", "cve"],
    metadata: null,
    agentId: "threat-scanner",
    agentName: "Threat scanner",
    pillarId: "security",
    region: "us-east-1",
  } as AggregatedFinding;
}

// Bounds are set against THIS fixture, which is deliberately heavier than an average
// finding: four long ARNs and a long title. A typical slim
// row is 379 bytes of props and 778 of markup (1,157 total). This fixture runs about 1.8x
// heavier (611 bytes of props per row measured here), and a full 2,000-row page of it comes to
// about 4.1 MB of props plus markup, measured against the real FindingsList component. So the
// bounds below carry fixture headroom while still failing on the regression they exist to catch:
// a row that regains just `description` grows to roughly 1,048 bytes of props, and a 2,000-row
// page of it crosses 4.9 MB; regaining recommendation.summary, evidence and tags too pushes a page
// past 5.57 MB. Do NOT tighten these to the real-data numbers. The fixture is not real data. Do NOT
// loosen the page bound past 5 MB, or it stops catching a regressed row.
describe("findings payload budget", () => {
  it("keeps a wire row under 700 bytes", () => {
    const rows = Array.from({ length: 200 }, (_, i) => projectSlim(realistic(i)));
    const perRow = Buffer.byteLength(JSON.stringify(rows)) / rows.length;
    expect(perRow).toBeLessThan(700);
  });

  it("keeps the row of a finding that lists 200 priced resources under 700 bytes", () => {
    const ids = Array.from({ length: 200 }, (_, i) => `arn:aws:rds:us-east-1:123456789012:db:orders-${i}`);
    const row = projectSlim({
      ...realistic(0),
      resource: { type: "aws:rds:db", ids, region: "us-east-1", total_count: 214 },
      metadata: { savings_by_id: Object.fromEntries(ids.map((id) => [id, 11.77125])) },
    });
    expect(Buffer.byteLength(JSON.stringify(row))).toBeLessThan(700);
  });

  it("keeps a full page under 4.5 MB of props plus markup", () => {
    const rows = Array.from({ length: FINDINGS_PAGE_CAP }, (_, i) => projectSlim(realistic(i)));
    const props = Buffer.byteLength(JSON.stringify(rows));
    // FindingsList uses no hooks, so calling it directly is safe here; React renders its
    // hook-using SlimFindingRow children properly.
    const html = Buffer.byteLength(renderToStaticMarkup(FindingsList({ findings: rows })));
    expect(props + html).toBeLessThan(4.5 * 1024 * 1024);
  });

  it("ships no expanded detail in a full page of markup", () => {
    const rows = Array.from({ length: 50 }, (_, i) => projectSlim(realistic(i)));
    const html = renderToStaticMarkup(FindingsList({ findings: rows }));
    expect(html).not.toContain("d".repeat(420));
    expect(html).not.toContain("s".repeat(180));
    expect(html).not.toContain("inspector2.list_findings");
  });

  // An ALLOW-LIST, not a list of forbidden names. findings-slice.test.ts asserts that a few
  // specific fields are absent, which catches those names coming back but not a new heavy field
  // arriving under a different one (`debugInfo`, say). This pins the exact wire shape, so ANY
  // addition fails here and has to be a deliberate decision with the budget re-measured.
  it("ships exactly the agreed wire fields, and nothing else", () => {
    const row = projectSlim(realistic(0));
    expect(Object.keys(row).sort()).toEqual(
      [
        "agentId",
        "agentName",
        "finding_id",
        "metadata",
        "recommendation",
        "region",
        "resource",
        "runId",
        "severity",
        "title",
      ].sort(),
    );
    expect(Object.keys(row.resource).sort()).toEqual(["ids", "total_count", "type"].sort());
    expect(Object.keys(row.recommendation).sort()).toEqual(
      ["action_type", "estimated_impact_usd_monthly"].sort(),
    );
  });

  it("keeps the text for your agent off the findings LIST payload", () => {
    const slim = projectSlim(realistic(0));
    // It is built lazily in getFindingDetail. On the slim row it would repeat the whole finding,
    // rules and all, across up to 2000 rows.
    expect(Object.keys(slim)).not.toContain("agentText");
  });
});
