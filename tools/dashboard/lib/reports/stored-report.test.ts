// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { composeReport } from "@/lib/brief-compose";
import type { BriefInput } from "@/lib/brief-input";
import { parseStoredReport } from "./stored-report";

const candidate = {
  findingId: "f1", agentId: "iam-auditor", pillarId: "security" as const, severity: "high" as const,
  title: "Rotate the exposed key", recommendation: "Quick to fix.", resources: ["aws:iam:user:ci"], impactUsd: null, tags: [],
};
const input: BriefInput = {
  generatedAt: "2026-12-21T12:00:00Z", dateLine: "Week of December 21", windowDays: 7, dataVersion: "dv1",
  weekStart: "2026-12-21", orgContext: null,
  posture: { status: "risk", totalCritical: 0, headline: "Findings need attention", allAgentsRan: true },
  stats: { criticals: 0, highs: 1, costUsd: 12.5, ranCount: 1, totalAgents: 1, actionableTotal: 1, runCostUsd: 0.02 },
  pillars: [{ pillarId: "security", label: "Security", status: "risk", crit: 0, high: 1, lesser: 3, fullyChecked: false, agentNames: ["IAM Auditor"] }],
  practices: { inPlace: 1, gaps: 1, accepted: 0, notVerified: 0, notChecked: 0 },
  candidates: [candidate],
  pillarDetail: [{ pillarId: "security", label: "Security", findings: [candidate] }],
};
const narrative = {
  executiveVerdict: "Mostly steady.", executiveParagraphs: ["One."], complianceClause: null, technicalParagraphs: ["Two."],
  priorities: [{ title: "Rotate it", rationale: "Soon.", findingIds: ["f1"] }], pillarNotes: { security: "One item." },
};
const composed = () => composeReport(input, narrative, { label: "Acme", accountId: "111122223333" }, "model-1");
const stored = (over: Record<string, unknown> = {}) => ({ ...JSON.parse(JSON.stringify(composed())), ...over });

describe("parseStoredReport", () => {
  // The /reports page adds criticals and highs together, and two of these add up to Infinity.
  it("refuses a count that is not a plausible whole number", () => {
    for (const criticals of [1e308, 1_000_001, 1.5, -1]) {
      expect(parseStoredReport(stored({ stats: { ...composed().stats, criticals } })), String(criticals)).toBeNull();
    }
  });

  it("reads back exactly what composeReport wrote, narrative or not", () => {
    expect(parseStoredReport(stored())).toEqual(composed());
    const degraded = { ...composeReport(input, null, { label: "Acme", accountId: null }, null), degradedAttempts: 2 };
    expect(parseStoredReport(JSON.parse(JSON.stringify(degraded)))).toEqual(degraded);
  });

  it("still reads a report written before the later fields existed", () => {
    const old = stored({ technical: { intro: "An older, single paragraph." }, posture: { status: "risk", headline: "x" } });
    delete old.practices;
    delete old.stats.runCostUsd;
    delete old.pillars[0].lesser;
    delete old.pillars[0].fullyChecked;
    const back = parseStoredReport(old);
    expect(back?.technical).toEqual({ paragraphs: ["An older, single paragraph."] });
    expect(back?.stats.runCostUsd).toBe(0);
    expect(back?.practices).toBeUndefined();
    expect(back?.pillars[0]?.lesser).toBeUndefined();
    expect(back?.pillars[0]?.fullyChecked).toBeUndefined();
    expect(back?.posture.allAgentsRan).toBe(false);
  });

  // The report is read back from the connected account's own bucket, and it goes into an email sent from
  // the dashboard's address, so whoever can write to that bucket must not choose what kind of value it holds.
  it.each([
    ["markup in place of a count", { stats: { ...composed().stats, criticals: '<a href="https://evil.example">Sign in</a>' } }],
    ["a severity of its own", { priorities: [{ ...composed().priorities[0], severity: "<b>" }] }],
    ["an object in place of the week", { dateLine: { toString: "x" } }],
    ["a list in place of the summary", { executive: ["x"] }],
    ["more paragraphs than a brief has", { executive: { ...composed().executive, paragraphs: Array(101).fill("x") } }],
  ])("reads %s as no report", (_name, over) => {
    expect(parseStoredReport(stored(over))).toBeNull();
  });

  it.each([null, [], "report", 7])("reads %j as no report", (raw) => {
    expect(parseStoredReport(raw)).toBeNull();
  });
});
