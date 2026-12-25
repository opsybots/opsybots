// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { findingsToCsv } from "./findings-csv";
import type { AggregatedFinding } from "./all-findings";

function af(over: Partial<AggregatedFinding> & { finding_id: string }): AggregatedFinding {
  return {
    finding_id: over.finding_id,
    severity: over.severity ?? "high",
    title: over.title ?? "Title",
    description: over.description ?? "Desc",
    resource: over.resource ?? { type: "aws:s3:bucket", ids: ["b1"], region: null },
    evidence: over.evidence ?? {},
    recommendation:
      over.recommendation ?? {
        summary: "Do the thing",
        confidence: "high",
        action_type: "manual_review",
        estimated_impact_usd_monthly: null,
      },
    tags: over.tags ?? [],
    metadata: over.metadata ?? null,
    agentId: over.agentId ?? "cost-watchdog",
    agentName: over.agentName ?? "Cost Watchdog",
    pillarId: over.pillarId ?? null,
    region: over.region ?? "us-east-1",
    runId: over.runId ?? "run-1",
  };
}

const HEADER =
  "Severity,Agent,Region,Title,Description,Resource type,Resource IDs,Recommendation,Est. monthly impact (USD),Confidence,Action type,Tags,Status,Finding ID";

describe("findingsToCsv", () => {
  it("emits the analyst header row in order (even for an empty list)", () => {
    expect(findingsToCsv([])).toBe(HEADER);
  });

  it("renders one row per finding with expected cells", () => {
    const csv = findingsToCsv([
      af({
        finding_id: "f1",
        severity: "critical",
        agentName: "IAM Auditor",
        region: "us-west-2",
        title: "Open port",
        description: "Port 22 open",
        resource: { type: "aws:ec2:sg", ids: ["sg-1", "sg-2"], region: "us-west-2" },
        recommendation: {
          summary: "Close it",
          confidence: "medium",
          action_type: "auto_remediable",
          estimated_impact_usd_monthly: 12.5,
        },
        tags: ["net", "prod"],
      }),
    ]);
    const row = csv.split("\r\n")[1];
    expect(row).toBe(
      "critical,IAM Auditor,us-west-2,Open port,Port 22 open,aws:ec2:sg,sg-1; sg-2,Close it,12.5,medium,auto_remediable,net; prod,Active,f1",
    );
  });

  it("quotes cells containing a comma", () => {
    const csv = findingsToCsv([af({ finding_id: "f", title: "a, b" })]);
    expect(csv.split("\r\n")[1]).toContain('"a, b"');
  });

  it("doubles embedded quotes and wraps in quotes", () => {
    const csv = findingsToCsv([af({ finding_id: "f", description: 'say "hi"' })]);
    expect(csv.split("\r\n")[1]).toContain('"say ""hi"""');
  });

  it("wraps and preserves an embedded newline", () => {
    const csv = findingsToCsv([af({ finding_id: "f", description: "line1\nline2" })]);
    expect(csv.split("\r\n")[1]).toContain('"line1\nline2"');
  });

  it("joins resource ids and tags with a semicolon-space", () => {
    const csv = findingsToCsv([
      af({ finding_id: "f", resource: { type: "t", ids: ["a", "b", "c"], region: null }, tags: ["x", "y"] }),
    ]);
    const row = csv.split("\r\n")[1];
    expect(row).toContain("a; b; c");
    expect(row).toContain("x; y");
  });

  it("renders an empty cell for null impact and a raw number otherwise", () => {
    const nul = findingsToCsv([af({ finding_id: "f" })]).split("\r\n")[1]!.split(",")[8];
    expect(nul).toBe("");
    const num = findingsToCsv([
      af({
        finding_id: "f",
        recommendation: { summary: "s", confidence: "low", action_type: "informational", estimated_impact_usd_monthly: 1234.5 },
      }),
    ])
      .split("\r\n")[1]!
      .split(",")[8];
    expect(num).toBe("1234.5");
  });

  it("derives Status from suppression metadata", () => {
    const cell = (over: Partial<AggregatedFinding> & { finding_id: string }) =>
      findingsToCsv([af(over)]).split("\r\n")[1]!.split(",")[12];
    expect(cell({ finding_id: "f" })).toBe("Active");
    expect(cell({ finding_id: "f", metadata: { suppressed: true } })).toBe("Suppressed");
    expect(cell({ finding_id: "f", metadata: { partially_suppressed: true } })).toBe("Partially suppressed");
    expect(cell({ finding_id: "f", metadata: { suppression_pending: true } })).toBe("Active (pending)");
  });

  it("emits header plus one row per finding", () => {
    const csv = findingsToCsv([af({ finding_id: "a" }), af({ finding_id: "b" }), af({ finding_id: "c" })]);
    expect(csv.split("\r\n")).toHaveLength(4);
  });

  describe("formula-injection hardening", () => {
    it("prefixes a text cell starting with = with a single quote", () => {
      const csv = findingsToCsv([af({ finding_id: "f", title: "=SUM(A1)" })]);
      expect(csv.split("\r\n")[1]!.split(",")[3]).toBe("'=SUM(A1)");
    });

    it("prefixes cells starting with +, -, or @", () => {
      const csv = findingsToCsv([
        af({
          finding_id: "f",
          description: "+cmd",
          resource: { type: "t", ids: ["@evil"], region: null },
          tags: ["-danger"],
        }),
      ]);
      const cells = csv.split("\r\n")[1]!.split(",");
      expect(cells[4]).toBe("'+cmd"); // Description
      expect(cells[6]).toBe("'@evil"); // Resource IDs
      expect(cells[11]).toBe("'-danger"); // Tags
    });

    it("prefixes cells starting with a leading tab or carriage return", () => {
      const tabCsv = findingsToCsv([af({ finding_id: "f", title: "\t=cmd" })]);
      expect(tabCsv.split("\r\n")[1]!.split(",")[3]).toBe("'\t'=cmd");
      const crCsv = findingsToCsv([af({ finding_id: "f", resource: { type: "t", ids: ["\rx"], region: null } })]);
      // CR triggers RFC 4180 quoting, so the guarded cell is wrapped in quotes.
      expect(crCsv.split("\r\n")[1]).toContain(`"'\rx"`);
    });

    it("leaves a benign cell (no trigger char) unchanged", () => {
      const csv = findingsToCsv([af({ finding_id: "f", title: "Open port" })]);
      expect(csv.split("\r\n")[1]!.split(",")[3]).toBe("Open port");
    });

    it("does NOT prefix the numeric impact column, preserving a negative value", () => {
      const csv = findingsToCsv([
        af({
          finding_id: "f",
          recommendation: { summary: "s", confidence: "low", action_type: "informational", estimated_impact_usd_monthly: -5 },
        }),
      ]);
      expect(csv.split("\r\n")[1]!.split(",")[8]).toBe("-5");
    });

    it("guards then RFC 4180-quotes a cell that both triggers a formula and contains a comma", () => {
      const csv = findingsToCsv([af({ finding_id: "f", title: "=a,b" })]);
      expect(csv.split("\r\n")[1]).toContain(`"'=a,b"`);
    });
  });
});

it("guards a resource id or a tag after the first one", () => {
  const csv = findingsToCsv([
    af({ finding_id: "f1", resource: { type: "t", ids: ["i-1", "=HYPERLINK(1)"], region: null }, tags: ["net", "@x"] }),
  ]);
  expect(csv).toContain("i-1; '=HYPERLINK(1)");
  expect(csv).toContain("net; '@x");
});
