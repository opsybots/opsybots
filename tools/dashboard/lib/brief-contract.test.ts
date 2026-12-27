// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { enforceBriefContract } from "./brief-contract";
import type { BriefInput } from "./brief-input";
import type { BriefNarrative } from "./brief-schema";

const input: BriefInput = {
  generatedAt: "2026-07-30T12:00:00Z", dateLine: "Week of July 27", windowDays: 7,
  dataVersion: "v1", weekStart: "2026-07-27", orgContext: null,
  posture: { status: "risk", totalCritical: 2, headline: "Action needed", allAgentsRan: true },
  stats: { criticals: 2, highs: 1, costUsd: 310, ranCount: 1, totalAgents: 2, actionableTotal: 3, runCostUsd: 0.19 },
  pillars: [
    { pillarId: "security", label: "Security", status: "risk", crit: 2, high: 1, lesser: 0, fullyChecked: true, agentNames: ["Threat Scanner"] },
    { pillarId: "cost", label: "Cost", status: "healthy", crit: 0, high: 0, lesser: 1, fullyChecked: true, agentNames: ["Cost Watchdog"] },
  ],
  candidates: [
    // Real resource strings are "aws:<service>:<kind>:<id>", four segments: brief-input.ts
    // joins `${f.resource.type}:${id}` and every agent's Resource.type is itself "aws:<service>:<kind>".
    { findingId: "f1", agentId: "threat-scanner", pillarId: "security", severity: "critical", title: "Patch the base image", recommendation: "Rebuild from a patched base image.", resources: ["aws:ecr:repository:paymentsvc-runtime"], impactUsd: null, tags: [] },
    { findingId: "f2", agentId: "threat-scanner", pillarId: "security", severity: "high", title: "Upgrade the client library", recommendation: "Upgrade to a supported release.", resources: ["aws:lambda:function:qa"], impactUsd: null, tags: [] },
    { findingId: "f3", agentId: "cost-watchdog", pillarId: "cost", severity: "low", title: "Move old volumes to gp3", recommendation: "Change the volume type.", resources: [], impactUsd: 4, tags: [] },
  ],
  pillarDetail: [],
};

const clean: BriefNarrative = {
  executiveVerdict: "Mostly steady, with one focus area.",
  executiveParagraphs: ["A focused patch pass clears most of it."],
  complianceClause: null,
  technicalParagraphs: ["Container currency is the theme this week."],
  priorities: [{ title: "Patch the container images", rationale: "Highest risk this week.", findingIds: ["f1", "f2"] }],
  pillarNotes: { security: "One focus area.", cost: "Nothing pressing." },
};

describe("enforceBriefContract, structural rules", () => {
  it("passes a clean narrative through unchanged with no violations", () => {
    const r = enforceBriefContract(clean, input);
    expect(r.violations).toEqual([]);
    expect(r.narrative).toEqual(clean);
  });

  it("drops an unknown pillarNotes key and reports it", () => {
    const bad = { ...clean, pillarNotes: { ...clean.pillarNotes, Security: "label-cased", nonsense: "x" } };
    const r = enforceBriefContract(bad, input);
    expect(Object.keys(r.narrative.pillarNotes).sort()).toEqual(["cost", "security"]);
    expect(r.violations.filter((v) => v.rule === "pillar-note-unknown-key").map((v) => v.field).sort())
      .toEqual(["pillarNotes.Security", "pillarNotes.nonsense"]);
  });

  it("reports a pillar that has no note, and treats whitespace as absent", () => {
    const bad = { ...clean, pillarNotes: { security: "One focus area.", cost: "   " } };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.pillarNotes.cost).toBeUndefined();
    expect(r.violations).toContainEqual({ rule: "pillar-note-missing", field: "pillarNotes.cost" });
  });

  it("reports the exact bug that shipped: only the example key populated", () => {
    const bad = { ...clean, pillarNotes: { security: "One focus area." } };
    const r = enforceBriefContract(bad, input);
    expect(r.violations).toContainEqual({ rule: "pillar-note-missing", field: "pillarNotes.cost" });
  });

  it("drops a note about a pillar the model was shown no finding for, which can only be invented", () => {
    // A real report said "spend is within expected ranges" of a pillar with nothing in it. No agent
    // compares spend with anything. The card then says what the counts and the status show.
    const noCost = { ...input, candidates: input.candidates.filter((c) => c.pillarId !== "cost") };
    const r = enforceBriefContract(
      { ...clean, pillarNotes: { ...clean.pillarNotes, cost: "Spend is within expected ranges." } }, noCost,
    );
    expect(r.narrative.pillarNotes).toEqual({ security: "One focus area." });
    expect(r.violations).toEqual([{ rule: "pillar-note-without-findings", field: "pillarNotes.cost" }]);
  });

  it("does not miss a note for a pillar with no finding", () => {
    const noCost = { ...input, candidates: input.candidates.filter((c) => c.pillarId !== "cost") };
    const r = enforceBriefContract({ ...clean, pillarNotes: { security: "One focus area." } }, noCost);
    expect(r.violations).toEqual([]);
  });

  it("stores a pillar note trimmed, not the raw whitespace-padded value it tested", () => {
    const bad = { ...clean, pillarNotes: { ...clean.pillarNotes, security: "  One focus area.  " } };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.pillarNotes.security).toBe("One focus area.");
  });

  it("drops an unknown findingId but keeps the priority when others survive", () => {
    const bad = { ...clean, priorities: [{ title: "Patch", rationale: "why", findingIds: ["f1", "ghost"] }] };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.priorities[0]!.findingIds).toEqual(["f1"]);
    expect(r.violations).toContainEqual({ rule: "priority-unknown-finding-id", field: "priorities[0]", detail: "1" });
  });

  it("drops a priority whose findingIds are all unknown", () => {
    const bad = { ...clean, priorities: [{ title: "Ghost", rationale: "why", findingIds: ["nope", "gone"] }] };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.priorities).toHaveLength(0);
    expect(r.violations).toContainEqual({ rule: "priority-all-finding-ids-unknown", field: "priorities[0]" });
  });
});

describe("enforceBriefContract, prose rules", () => {
  it("drops a paragraph that names a candidate resource, keeping the others", () => {
    const bad = {
      ...clean,
      executiveParagraphs: ["The paymentsvc-runtime image is the problem.", "Everything else is steady."],
    };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.executiveParagraphs).toEqual(["Everything else is steady."]);
    const v = r.violations.find((x) => x.rule === "resource-id-in-prose");
    expect(v?.field).toBe("executiveParagraphs[0]");
    expect(v?.matchLength).toBe("paymentsvc-runtime".length);
    expect(v?.detail).toBeUndefined(); // never log the matched text
  });

  it("substitutes the mechanical sentence when every paragraph leaks", () => {
    const bad = { ...clean, executiveParagraphs: ["paymentsvc-runtime is broken.", "See paymentsvc-runtime."] };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.executiveParagraphs).toEqual(["A detailed narrative is not available for this run."]);
  });

  it("substitutes the candidate title and recommendation when a priority leaks", () => {
    const bad = {
      ...clean,
      priorities: [{ title: "Rebuild paymentsvc-runtime", rationale: "It is stale.", findingIds: ["f1"] }],
    };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.priorities[0]!.title).toBe("Patch the base image");
    expect(r.narrative.priorities[0]!.rationale).toBe("Rebuild from a patched base image.");
  });

  it("records a resource-id-in-prose violation, id length only, when a priority's title leaks", () => {
    const bad = {
      ...clean,
      priorities: [{ title: "Rebuild paymentsvc-runtime", rationale: "It is stale.", findingIds: ["f1"] }],
    };
    const r = enforceBriefContract(bad, input);
    const v = r.violations.find((x) => x.rule === "resource-id-in-prose" && x.field === "priorities[0].title");
    expect(v).toBeDefined();
    expect(v?.matchLength).toBe("paymentsvc-runtime".length);
    expect(v?.detail).toBeUndefined(); // never log the matched resource identifier
  });

  it("records a resource-id-in-prose violation, id length only, when a priority's rationale leaks", () => {
    const bad = {
      ...clean,
      priorities: [
        { title: "Rebuild the image", rationale: "Because paymentsvc-runtime is stale.", findingIds: ["f1"] },
      ],
    };
    const r = enforceBriefContract(bad, input);
    const v = r.violations.find((x) => x.rule === "resource-id-in-prose" && x.field === "priorities[0].rationale");
    expect(v).toBeDefined();
    expect(v?.matchLength).toBe("paymentsvc-runtime".length);
    expect(v?.detail).toBeUndefined(); // never log the matched resource identifier
  });

  it("does not trip on a short resource id that appears as an ordinary word", () => {
    // candidate f2 carries "aws:lambda:function:qa"; the bare id "qa" is below the length
    // floor and must not match.
    const ok = { ...clean, executiveParagraphs: ["The qa team owns the remaining work."] };
    const r = enforceBriefContract(ok, input);
    expect(r.violations.filter((v) => v.rule === "resource-id-in-prose")).toEqual([]);
    expect(r.narrative.executiveParagraphs).toEqual(["The qa team owns the remaining work."]);
  });

  it("matches the full type:id token even when the bare id alone is below the length floor", () => {
    // candidate f2 carries "aws:lambda:function:qa": the bare id "qa" is too short to be added
    // as its own token (see the previous test), but the full "aws:lambda:function:qa" string
    // clears MIN_TOKEN_LENGTH and the generality guard (it is over 12 characters), so prose
    // echoing the compound form verbatim must still be caught.
    const bad = {
      ...clean,
      executiveParagraphs: ["The aws:lambda:function:qa function needs an upgrade.", "Nothing else changed."],
    };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.executiveParagraphs).toEqual(["Nothing else changed."]);
    const v = r.violations.find((x) => x.rule === "resource-id-in-prose");
    expect(v?.field).toBe("executiveParagraphs[0]");
    expect(v?.matchLength).toBe("aws:lambda:function:qa".length);
  });

  it("does not match a resource token embedded inside a longer word", () => {
    const ok = { ...clean, executiveParagraphs: ["Nothing about xpaymentsvc-runtimex here."] };
    const r = enforceBriefContract(ok, input);
    expect(r.violations.filter((v) => v.rule === "resource-id-in-prose")).toEqual([]);
  });

  it("replaces em dashes and reports the field", () => {
    const bad = { ...clean, executiveVerdict: "Steady \u2014 with one focus area." };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.executiveVerdict).toBe("Steady, with one focus area.");
    expect(r.violations).toContainEqual({ rule: "em-dash-in-prose", field: "executiveVerdict" });
  });

  it("leaves no stray comma when an em dash opens or closes the text", () => {
    const bad = {
      ...clean,
      executiveVerdict: "\u2014 Steady, with one focus area\u2014",
    };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.executiveVerdict).toBe("Steady, with one focus area");
    expect(r.narrative.executiveVerdict.startsWith(",")).toBe(false);
    expect(r.narrative.executiveVerdict.endsWith(",")).toBe(false);
  });

  it("reports digits and severity words without altering the text", () => {
    const bad = { ...clean, executiveParagraphs: ["There are 3 critical items outstanding."] };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.executiveParagraphs).toEqual(["There are 3 critical items outstanding."]);
    expect(r.violations).toContainEqual({ rule: "number-in-prose", field: "executiveParagraphs[0]", detail: "3" });
    expect(r.violations).toContainEqual({ rule: "severity-word-in-prose", field: "executiveParagraphs[0]", detail: "critical" });
  });

  it("checks the compliance clause and technical paragraphs too", () => {
    const bad = {
      ...clean,
      complianceClause: "Costs about $40 a month.",
      technicalParagraphs: ["The paymentsvc-runtime image lags.", "Currency is the theme."],
    };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.technicalParagraphs).toEqual(["Currency is the theme."]);
    expect(r.violations.some((v) => v.rule === "number-in-prose" && v.field === "complianceClause")).toBe(true);
  });

  it("drops a pillar note that names a candidate resource, recording resource-id-in-prose only", () => {
    const bad = {
      ...clean,
      pillarNotes: { ...clean.pillarNotes, security: "The paymentsvc-runtime image needs a patch." },
    };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.pillarNotes.security).toBeUndefined();
    const v = r.violations.find((x) => x.rule === "resource-id-in-prose" && x.field === "pillarNotes.security");
    expect(v).toBeDefined();
    expect(v?.matchLength).toBe("paymentsvc-runtime".length);
    expect(v?.detail).toBeUndefined(); // never log the matched resource identifier
    expect(
      r.violations.some((x) => x.rule === "pillar-note-missing" && x.field === "pillarNotes.security"),
    ).toBe(false); // dropped-for-resource must not also count as missing
  });

  it("repairs an em dash in a pillar note in place and reports it", () => {
    const bad = { ...clean, pillarNotes: { ...clean.pillarNotes, security: "Steady \u2014 with one focus area." } };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.pillarNotes.security).toBe("Steady, with one focus area.");
    expect(r.violations).toContainEqual({ rule: "em-dash-in-prose", field: "pillarNotes.security" });
  });

  it("reports a digit in a pillar note without altering the text", () => {
    const bad = { ...clean, pillarNotes: { ...clean.pillarNotes, security: "3 items need attention this week." } };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.pillarNotes.security).toBe("3 items need attention this week.");
    expect(r.violations).toContainEqual({ rule: "number-in-prose", field: "pillarNotes.security", detail: "3" });
  });

  it("the demo narrative satisfies the contract", async () => {
    const { DEMO_NARRATIVE } = await import("@/test/fixtures/sample-runs");
    const demoInput = {
      ...input,
      pillars: (["security", "cost", "availability", "operations", "performance"] as const).map((id) => ({
        pillarId: id, label: id, status: "healthy" as const, crit: 0, high: 0, lesser: 0, fullyChecked: true, agentNames: [],
      })),
      candidates: [],
    };
    const r = enforceBriefContract(DEMO_NARRATIVE, demoInput);
    expect(r.violations.filter((v) => v.rule === "pillar-note-missing")).toEqual([]);
    expect(r.violations.filter((v) => v.rule === "pillar-note-unknown-key")).toEqual([]);
  });
});

// The resource token must be the segment AFTER THE LAST colon (production resources are
// "aws:<service>:<kind>:<id>", four segments), and a bare id is only eligible to redact prose
// when it looks machine-generated, not merely long enough to be an ordinary word.
const guardInput: BriefInput = {
  ...input,
  candidates: [
    { findingId: "g1", agentId: "reliability-scanner", pillarId: "availability", severity: "high", title: "Fix the primary", recommendation: "Enable Multi-AZ.", resources: ["aws:rds:db:orders-prod"], impactUsd: null, tags: [] },
    { findingId: "g2", agentId: "security-scanner", pillarId: "security", severity: "medium", title: "Restrict the bucket", recommendation: "Block public access.", resources: ["aws:s3:bucket:backups"], impactUsd: null, tags: [] },
    { findingId: "g3", agentId: "iam-auditor", pillarId: "security", severity: "high", title: "Rotate the key", recommendation: "Rotate the access key.", resources: ["aws:iam:user:ci-deploy"], impactUsd: null, tags: [] },
    { findingId: "g4", agentId: "performance-scanner", pillarId: "performance", severity: "medium", title: "Resize the instance", recommendation: "Move to a larger type.", resources: ["aws:ec2:instance:web02east"], impactUsd: null, tags: [] },
  ],
};

describe("resourceTokens, the generality guard", () => {
  it("catches and repairs prose naming the bare id of a realistic resource", () => {
    const bad = {
      ...clean,
      executiveParagraphs: ["The orders-prod database is the bottleneck.", "Everything else is steady."],
    };
    const r = enforceBriefContract(bad, guardInput);
    expect(r.narrative.executiveParagraphs).toEqual(["Everything else is steady."]);
    expect(r.violations.some((v) => v.rule === "resource-id-in-prose" && v.field === "executiveParagraphs[0]")).toBe(
      true,
    );
  });

  it("does not drop prose using an ordinary English word that happens to be a bucket's bare id", () => {
    const ok = { ...clean, executiveParagraphs: ["We recommend more frequent backups this month."] };
    const r = enforceBriefContract(ok, guardInput);
    expect(r.violations.filter((v) => v.rule === "resource-id-in-prose")).toEqual([]);
    expect(r.narrative.executiveParagraphs).toEqual(["We recommend more frequent backups this month."]);
  });

  it("still matches a short id, under the 12-character generic-word floor, that contains a hyphen", () => {
    // "ci-deploy" is 9 characters, below GENERIC_WORD_LENGTH; it is eligible only because it
    // contains a hyphen.
    const bad = { ...clean, executiveParagraphs: ["Rotate ci-deploy credentials today.", "Everything else is steady."] };
    const r = enforceBriefContract(bad, guardInput);
    expect(r.narrative.executiveParagraphs).toEqual(["Everything else is steady."]);
    expect(r.violations.some((v) => v.rule === "resource-id-in-prose")).toBe(true);
  });

  it("still matches a short id, under the 12-character generic-word floor, that contains a digit", () => {
    // "web02east" is 9 characters and has no hyphen; it is eligible only because it contains digits.
    const bad = { ...clean, executiveParagraphs: ["Please resize web02east soon.", "Everything else is steady."] };
    const r = enforceBriefContract(bad, guardInput);
    expect(r.narrative.executiveParagraphs).toEqual(["Everything else is steady."]);
    expect(r.violations.some((v) => v.rule === "resource-id-in-prose")).toBe(true);
  });
});

describe("enforceBriefContract, the verdict repair", () => {
  it("replaces a leaking verdict with the posture-derived sentence, never the missing-narrative sentence", () => {
    const bad = { ...clean, executiveVerdict: "The paymentsvc-runtime image needs a rebuild first." };
    const r = enforceBriefContract(bad, input);
    // input.posture.status is "risk" in this fixture.
    expect(r.narrative.executiveVerdict).toBe("Findings need attention.");
    expect(r.narrative.executiveVerdict).not.toBe("A detailed narrative is not available for this run.");
    expect(r.narrative.executiveParagraphs).toEqual(clean.executiveParagraphs);
  });
});

describe("enforceBriefContract, executiveProseLost", () => {
  it("is false on a clean narrative", () => {
    const r = enforceBriefContract(clean, input);
    expect(r.executiveProseLost).toBe(false);
  });

  it("is false when only some executive paragraphs are dropped", () => {
    const bad = {
      ...clean,
      executiveParagraphs: ["The paymentsvc-runtime image is the problem.", "Everything else is steady."],
    };
    const r = enforceBriefContract(bad, input);
    expect(r.executiveProseLost).toBe(false);
  });

  it("is true when every executive paragraph leaks and the fallback sentence is substituted", () => {
    const bad = { ...clean, executiveParagraphs: ["paymentsvc-runtime is broken.", "See paymentsvc-runtime."] };
    const r = enforceBriefContract(bad, input);
    expect(r.narrative.executiveParagraphs).toEqual(["A detailed narrative is not available for this run."]);
    expect(r.executiveProseLost).toBe(true);
  });
});

describe("enforcePriorities, the em dash repair on a substituted title", () => {
  it("strips an em dash from the substituted title when the candidate's own title carries one", () => {
    // Mirrors a real agent title, cost-watchdog's "{n} EBS gp2 volumes \u2014 gp3 migration available".
    const emDashInput: BriefInput = {
      ...input,
      candidates: [
        { ...input.candidates[0]!, title: "12 EBS gp2 volumes \u2014 gp3 migration available" },
        input.candidates[1]!,
      ],
    };
    const bad = {
      ...clean,
      priorities: [{ title: "Rebuild paymentsvc-runtime", rationale: "It is stale.", findingIds: ["f1"] }],
    };
    const r = enforceBriefContract(bad, emDashInput);
    expect(r.narrative.priorities[0]!.title).toBe("12 EBS gp2 volumes, gp3 migration available");
    expect(r.narrative.priorities[0]!.title).not.toContain("\u2014");
  });
});
