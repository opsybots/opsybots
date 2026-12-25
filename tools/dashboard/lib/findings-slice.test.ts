// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  projectSlim,
  sliceFindings,
  cursorOf,
  sliceAfter,
  FINDINGS_PAGE_CAP,
  type SlimFinding,
  type FindingCursor,
} from "@/lib/findings-slice";
import { compareFindings } from "@/lib/all-findings";
import type { AggregatedFinding } from "@/lib/all-findings";

function mk(over: Partial<AggregatedFinding> = {}): AggregatedFinding {
  return {
    finding_id: "f-1",
    runId: "01KX1ZK41MQ7CYCNZ0WN5JCS1G",
    severity: "high",
    title: "Public S3 bucket",
    description: "d".repeat(400),
    resource: { type: "aws:s3:bucket", ids: ["a", "b", "c", "d", "e"], region: "us-east-1", total_count: null },
    evidence: { query: "q".repeat(80), raw: { a: 1, b: [1, 2, 3] }, s3_ref: null },
    recommendation: {
      summary: "s".repeat(200),
      estimated_impact_usd_monthly: 12.5,
      confidence: "high",
      action_type: "manual_review",
    },
    tags: ["one", "two", "three"],
    metadata: null,
    agentId: "security-scanner",
    agentName: "Security scanner",
    pillarId: "security",
    region: "us-east-1",
    ...over,
  } as AggregatedFinding;
}

describe("projectSlim", () => {
  it("truncates resource ids but keeps the pre-truncation total", () => {
    const s = projectSlim(mk());
    expect(s.resource.ids).toEqual(["a", "b", "c"]);
    expect(s.resource.total_count).toBe(5);
  });

  it("prefers the scanner's total_count over the id count", () => {
    const s = projectSlim(
      mk({ resource: { type: "aws:logs:group", ids: ["a", "b"], region: null, total_count: 214 } }),
    );
    expect(s.resource.total_count).toBe(214);
  });

  it("drops every field only an expanded row needs", () => {
    const s = projectSlim(mk()) as unknown as Record<string, unknown>;
    for (const dropped of ["description", "evidence", "tags", "pillarId"]) {
      expect(s).not.toHaveProperty(dropped);
    }
    const rec = s.recommendation as Record<string, unknown>;
    expect(rec).not.toHaveProperty("summary");
    expect(rec).not.toHaveProperty("confidence");
  });

  it("keeps everything the collapsed row, the five filters and the badges read", () => {
    const s = projectSlim(mk({ metadata: { suppressed: true, suppression: { reason: "known" } } }));
    expect(s.finding_id).toBe("f-1");
    expect(s.runId).toBe("01KX1ZK41MQ7CYCNZ0WN5JCS1G");
    expect(s.agentId).toBe("security-scanner");
    expect(s.agentName).toBe("Security scanner");
    expect(s.region).toBe("us-east-1");
    expect(s.severity).toBe("high");
    expect(s.title).toBe("Public S3 bucket");
    expect(s.resource.type).toBe("aws:s3:bucket");
    expect(s.recommendation.action_type).toBe("manual_review");
    expect(s.recommendation.estimated_impact_usd_monthly).toBe(12.5);
    expect(s.metadata).toEqual({ suppressed: true, suppression: { reason: "known" } });
  });

  it("leaves out what each resource saves, and keeps the rest of the metadata", () => {
    const s = projectSlim(
      mk({ metadata: { partially_suppressed: true, scan_scope: "x", savings_by_id: { a: 657, b: 12 } } }),
    );
    expect(s.metadata).toEqual({ partially_suppressed: true, scan_scope: "x" });
  });

  it("stays inside the payload budget for a realistic row", () => {
    const s = projectSlim(
      mk({
        title: "Critical vulnerability: CVE-2026-31337 in openssl (libssl3)",
        resource: {
          type: "aws:inspector2:finding",
          ids: [
            "arn:aws:ecs:us-east-1:123456789012:task/prod-cluster/0123456789abcdef0123456789abcdef",
            "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0",
            "arn:aws:lambda:us-east-1:123456789012:function:orders-api-handler",
          ],
          region: "us-east-1",
          total_count: 47,
        },
      }),
    );
    // This fixture encodes to 619 bytes. The bound is far below the ~1485 bytes the equivalent full
    // AggregatedFinding (description/evidence/tags included) encodes to.
    expect(Buffer.byteLength(JSON.stringify(s))).toBeLessThan(700);
  });
});

describe("sliceFindings", () => {
  // 2500 is a LITERAL deliberately larger than FINDINGS_PAGE_CAP. Never derive the corpus
  // size from the cap: a corpus of exactly CAP passes whether or not the slice exists.
  const CORPUS = 2500;
  const all = Array.from({ length: CORPUS }, (_, i) => mk({ finding_id: `f-${i}` }));

  it("returns exactly the cap and keeps the head of the sort order", () => {
    expect(CORPUS).toBeGreaterThan(FINDINGS_PAGE_CAP); // grow CORPUS if the cap ever exceeds it
    const rows = sliceFindings(all, 0, FINDINGS_PAGE_CAP);
    expect(rows).toHaveLength(FINDINGS_PAGE_CAP);
    expect(rows[0]!.finding_id).toBe("f-0");
    expect(rows.at(-1)!.finding_id).toBe(`f-${FINDINGS_PAGE_CAP - 1}`);
    expect(rows.some((r: SlimFinding) => r.finding_id === `f-${CORPUS - 1}`)).toBe(false);
  });

  it("pages from an offset", () => {
    const rows = sliceFindings(all, 2000, 100);
    expect(rows).toHaveLength(100);
    expect(rows[0]!.finding_id).toBe("f-2000");
  });

  it("returns what remains when the offset is near the end", () => {
    expect(sliceFindings(all, CORPUS - 10, 500)).toHaveLength(10);
    expect(sliceFindings(all, CORPUS + 50, 500)).toHaveLength(0);
  });
});

describe("sliceAfter", () => {
  // Severities deliberately interleaved so sorted order differs from insertion order.
  const SEVS = ["low", "critical", "info", "high", "medium"] as const;
  const all = Array.from({ length: 50 }, (_, i) =>
    mk({ finding_id: `f-${String(i).padStart(2, "0")}`, severity: SEVS[i % SEVS.length]! }),
  ).sort(compareFindings);

  it("returns the first page when the cursor is null", () => {
    const page = sliceAfter(all, null, 10);
    expect(page).toHaveLength(10);
    expect(page[0]!.finding_id).toBe(all[0]!.finding_id);
  });

  it("returns the rows strictly after the cursor, with no repeat and no gap", () => {
    const first = sliceAfter(all, null, 10);
    const second = sliceAfter(all, cursorOf(first.at(-1)!), 10);
    expect(second).toHaveLength(10);
    const ids = [...first, ...second].map((r) => r.finding_id);
    expect(new Set(ids).size).toBe(20); // no repeat
    expect(ids).toEqual(all.slice(0, 20).map((f) => f.finding_id)); // no gap, right order
  });

  it("walks the whole set in pages with no row lost or duplicated", () => {
    const seen: string[] = [];
    let cursor: FindingCursor | null = null;
    for (;;) {
      const page: ReturnType<typeof sliceAfter> = sliceAfter(all, cursor, 7);
      if (page.length === 0) break;
      seen.push(...page.map((r) => r.finding_id));
      cursor = cursorOf(page.at(-1)!);
    }
    expect(seen).toEqual(all.map((f) => f.finding_id));
  });

  // THE reason this task exists. Offset paging would repeat or skip here; keyset must not.
  it("is stable when rows are INSERTED before the cursor between pages", () => {
    const first = sliceAfter(all, null, 10);
    const cursor = cursorOf(first.at(-1)!);
    // Five new findings that sort ahead of the cursor (critical sorts first).
    // Prefix "0new-" (not "new-"): finding_id is the tie-break here since every mk() row
    // shares agentName/title, and "new-0" sorts AFTER "f-46" ('n' > 'f'), which would put
    // these rows after the cursor instead of before it. "0" < "f" puts them ahead, as intended.
    const grown = [
      ...all,
      ...Array.from({ length: 5 }, (_, i) => mk({ finding_id: `0new-${i}`, severity: "critical" })),
    ].sort(compareFindings);
    const second = sliceAfter(grown, cursor, 10);
    // Nothing the user already saw comes back...
    expect(second.some((r) => first.some((p) => p.finding_id === r.finding_id))).toBe(false);
    // ...and the row that followed the cursor originally is still the next one served.
    expect(second[0]!.finding_id).toBe(all[10]!.finding_id);
  });

  it("is stable when the cursor row itself is REMOVED between pages", () => {
    const first = sliceAfter(all, null, 10);
    const cursor = cursorOf(first.at(-1)!);
    const shrunk = all.filter((f) => f.finding_id !== cursor.finding_id);
    const second = sliceAfter(shrunk, cursor, 10);
    // The cursor is a position in the ordering, not a row reference, so its removal changes
    // nothing about what comes next.
    expect(second[0]!.finding_id).toBe(all[10]!.finding_id);
  });

  it("returns an empty page at the end rather than wrapping", () => {
    expect(sliceAfter(all, cursorOf(sliceAfter(all, null, 50).at(-1)!), 10)).toEqual([]);
  });
});

describe("sliceAfter with an ID that sits in two regions", () => {
  // After an agent's configured regions change, the same ID can briefly sit in two regions.
  function walk(all: AggregatedFinding[]): SlimFinding[] {
    const seen: SlimFinding[] = [];
    let cursor: FindingCursor | null = null;
    for (;;) {
      const page: SlimFinding[] = sliceAfter(all, cursor, 1);
      if (page.length === 0) break;
      seen.push(...page);
      cursor = cursorOf(page.at(-1)!);
    }
    return seen;
  }

  it("returns a row from each region exactly once", () => {
    const all = ["us-east-1", "us-west-2", "eu-west-1"]
      .map((region, i) => mk({ finding_id: "sec-s3-no-versioning", region, runId: `run-${i}` }))
      .sort(compareFindings);
    const seen = walk(all);
    expect(seen.map((r) => r.region).sort()).toEqual(["eu-west-1", "us-east-1", "us-west-2"]);
  });

  it("neither repeats nor loses a row when a newer run of the same agent and region lands between pages", () => {
    const rows = (runId: string) =>
      ["a", "b", "c", "d"].map((id) => mk({ finding_id: id, region: "us-east-1", runId }));
    const before = rows("run-1").sort(compareFindings);
    const first = sliceAfter(before, null, 2);
    // The next scan replaces the run: the same findings, now under a newer run id.
    const after = rows("run-2").sort(compareFindings);
    const second = sliceAfter(after, cursorOf(first.at(-1)!), 2);
    expect([...first, ...second].map((r) => r.finding_id)).toEqual(["a", "b", "c", "d"]);
  });
});
