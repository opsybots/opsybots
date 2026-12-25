// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { generateBriefNarrative, BriefProseRedactedError, briefModelId } from "./brief-narrative";
import type { BriefInput } from "./brief-input";
import { PILLARS } from "@/lib/pillars";

// Every stub `invoke` reports a model id now: generateBriefNarrative returns the id that
// actually produced the reply rather than letting the caller recompute one.
const MODEL_ID = "us.anthropic.claude-sonnet-4-6";

describe("brief model selection", () => {
  it("uses the region's geography and never the global profile", () => {
    for (const tier of ["balanced", "economy"] as const) {
      expect(briefModelId(tier, "eu-west-1").startsWith("eu.")).toBe(true);
      expect(briefModelId(tier, "us-east-1").startsWith("us.")).toBe(true);
      expect(briefModelId(tier, "ap-northeast-1").startsWith("jp.")).toBe(true);
      expect(briefModelId(tier, "eu-west-1").startsWith("global.")).toBe(false);
    }
  });

  it("defaults to the balanced tier", () => {
    expect(briefModelId(undefined, "eu-west-1")).toBe("eu.anthropic.claude-sonnet-4-6");
  });

  it("throws for a region with no honest geography rather than guessing", () => {
    // ca-central-1's only geo profile routes to the United States.
    expect(() => briefModelId("balanced", "ca-central-1")).toThrow();
  });
});

const input: BriefInput = {
  generatedAt: "2026-07-09T12:00:00Z", dateLine: "Week of July 6", windowDays: 7,
  dataVersion: "abc", weekStart: "2026-07-06", orgContext: null,
  posture: { status: "risk", totalCritical: 2, headline: "Action needed", allAgentsRan: true },
  stats: { criticals: 2, highs: 1, costUsd: 310, ranCount: 1, totalAgents: 1, actionableTotal: 3, runCostUsd: 0.19 },
  pillars: PILLARS.map((p) => ({
    pillarId: p.id, label: p.label, status: "healthy" as const, crit: 0, high: 0, agentNames: [],
  })), candidates: [
    { findingId: "f1", agentId: "threat-scanner", pillarId: "security", severity: "critical", title: "Outdated base image", recommendation: "patch", resources: ["ecr:qa"], impactUsd: null, tags: [] },
  ], pillarDetail: [],
};

const valid = JSON.stringify({
  executiveVerdict: "Mostly steady, with one focus area.",
  executiveParagraphs: ["Container images need a focused patch pass."],
  complianceClause: null,
  technicalParagraphs: ["Priorities below."],
  priorities: [{ title: "Patch the base image", rationale: "highest risk", findingIds: ["f1"] }],
  pillarNotes: {
    security: "One focus area.", cost: "Nothing pressing.", availability: "Backups are in place.",
    operations: "Currency is drifting.", performance: "Headroom is adequate.",
  },
});

describe("generateBriefNarrative", () => {
  it("parses a valid JSON response", async () => {
    const invoke = vi.fn(async () => ({ text: valid, modelId: MODEL_ID }));
    const out = await generateBriefNarrative(input, { invoke });
    expect(out.narrative.executiveVerdict).toContain("steady");
    expect(out.narrative.priorities[0]!.findingIds).toEqual(["f1"]);
    // The recorded provenance is what invoke REPORTED, never a recomputation from the region.
    expect(out.modelId).toBe(MODEL_ID);
    expect(invoke).toHaveBeenCalledOnce();
  });

  it("retries once on invalid JSON then succeeds", async () => {
    const invoke = vi
      .fn()
      .mockResolvedValueOnce({ text: "not json", modelId: MODEL_ID })
      .mockResolvedValueOnce({ text: valid, modelId: MODEL_ID });
    const out = await generateBriefNarrative(input, { invoke });
    expect(out.narrative.technicalParagraphs).toEqual(["Priorities below."]);
    expect(invoke).toHaveBeenCalledTimes(2);
  });

  it("throws after a second invalid response", async () => {
    const invoke = vi.fn(async () => ({ text: "still not json", modelId: MODEL_ID }));
    await expect(generateBriefNarrative(input, { invoke })).rejects.toThrow();
    expect(invoke).toHaveBeenCalledTimes(2);
  });

  it("parses a fenced JSON payload on the first attempt", async () => {
    const invoke = vi.fn(async () => ({ text: "```json\n" + valid + "\n```", modelId: MODEL_ID }));
    const out = await generateBriefNarrative(input, { invoke });
    expect(out.narrative.technicalParagraphs).toEqual(["Priorities below."]);
    expect(invoke).toHaveBeenCalledOnce();
  });

  it("parses a preambled JSON payload on the first attempt", async () => {
    const invoke = vi.fn(async () => ({
      text: "Here is the JSON you requested:\n" + valid,
      modelId: MODEL_ID,
    }));
    const out = await generateBriefNarrative(input, { invoke });
    expect(out.narrative.technicalParagraphs).toEqual(["Priorities below."]);
    expect(invoke).toHaveBeenCalledOnce();
  });

  it("retries once when valid JSON fails schema validation, then succeeds", async () => {
    const invalidShape = JSON.stringify({
      executiveVerdict: "Mostly steady, with one focus area.",
      executiveParagraphs: ["Container images need a focused patch pass."],
      complianceClause: null,
      technicalParagraphs: ["Priorities below."],
      priorities: [{ title: "Patch the base image", rationale: "highest risk" }],
      pillarNotes: { security: "one focus area" },
    });
    const invoke = vi
      .fn()
      .mockResolvedValueOnce({ text: invalidShape, modelId: MODEL_ID })
      .mockResolvedValueOnce({ text: valid, modelId: MODEL_ID });
    const out = await generateBriefNarrative(input, { invoke });
    expect(out.narrative.technicalParagraphs).toEqual(["Priorities below."]);
    expect(invoke).toHaveBeenCalledTimes(2);
  });

  it("returns the contract-repaired narrative, not the raw model reply", async () => {
    // A dedicated fixture. No resources on the candidate, so resource-in-prose scrubbing never
    // fires and the only violations in play are the two under test.
    const localInput: BriefInput = {
      generatedAt: "2026-07-09T12:00:00Z", dateLine: "Week of July 6", windowDays: 7,
      dataVersion: "contract-check", weekStart: "2026-07-06", orgContext: null,
      posture: { status: "risk", totalCritical: 1, headline: "Action needed", allAgentsRan: true },
      stats: { criticals: 1, highs: 0, costUsd: null, ranCount: 1, totalAgents: 1, actionableTotal: 1, runCostUsd: 0.1 },
      pillars: [], candidates: [
        { findingId: "f1", agentId: "threat-scanner", pillarId: "security", severity: "critical", title: "Outdated base image", recommendation: "patch", resources: [], impactUsd: null, tags: [] },
      ], pillarDetail: [],
    };

    const rawReply = JSON.stringify({
      executiveVerdict: "Mostly steady, with one focus area.",
      executiveParagraphs: ["Container images need a focused patch pass."],
      complianceClause: null,
      technicalParagraphs: ["Priorities below."],
      // "ghost" is not a candidate finding id: the contract must drop it from this priority's
      // findingIds while keeping the priority, since "f1" still matches a real candidate.
      priorities: [{ title: "Patch the base image", rationale: "highest risk", findingIds: ["f1", "ghost"] }],
      // "Security" (label-cased) is not a real pillar id ("security" is): the contract must
      // drop this key entirely.
      pillarNotes: { Security: "one focus area" },
    });

    const invoke = vi.fn(async () => ({ text: rawReply, modelId: MODEL_ID }));
    // Both repaired violations are alarmable, so this also fires brief_contract_violation, a raw
    // stream write, not console.error.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const out = await generateBriefNarrative(localInput, { invoke });
    stderrSpy.mockRestore();

    expect(out.narrative.pillarNotes).not.toHaveProperty("Security");
    expect(out.narrative.priorities).toHaveLength(1);
    expect(out.narrative.priorities[0]!.findingIds).toEqual(["f1"]);
  });

  // Freezes the exact shape of the Bedrock payload, because a widened payload silently sends more
  // of the customer's data to the model than the brief is meant to, and nothing else would fail.
  // Salvaged from the unmerged PR #268, which was written after exactly that drift, then
  // re-derived against the current userPrompt.
  //
  // The fixture is deliberately FATTENED: every field the payload leaves out carries a
  // distinctive non-empty value here, so a leak surfaces as recognizable content rather than as
  // an empty array that reads like an absence.
  it("sends only the documented weekly-brief fields to Bedrock", async () => {
    const fat: BriefInput = {
      ...input,
      pillars: input.pillars.map((p) => ({
        ...p, crit: 3, high: 4, agentNames: ["Cost Watchdog"],
      })),
      candidates: [{ ...input.candidates[0]!, impactUsd: 412, tags: ["cve-tag"] }],
      pillarDetail: [
        {
          pillarId: "security", label: "Security",
          findings: [{ ...input.candidates[0]!, impactUsd: 412, tags: ["cve-tag"] }],
        },
      ],
    };

    let user = "";
    await generateBriefNarrative(fat, {
      invoke: async (_system, u) => {
        user = u;
        return { text: valid, modelId: MODEL_ID };
      },
    });
    const payload = JSON.parse(user) as Record<string, unknown>;

    expect(Object.keys(payload).sort()).toEqual([
      "candidates",
      "orgContext",
      "outputShape",
      "pillars",
      "posture",
      "stats",
    ]);
    expect(Object.keys((payload.pillars as Record<string, unknown>[])[0]!).sort()).toEqual([
      "label",
      "pillarId",
      "status",
    ]);
    expect(Object.keys((payload.candidates as Record<string, unknown>[])[0]!).sort()).toEqual([
      "agent",
      "findingId",
      "pillar",
      "recommendation",
      "resources",
      "severity",
      "title",
    ]);
    // posture is the headline STRING alone, never the object carrying status and totalCritical.
    expect(payload.posture).toBe("Action needed");

    const wire = JSON.stringify(payload);
    for (const key of ["agentNames", "impactUsd", "tags", "pillarDetail", "crit", "high"]) {
      expect(wire).not.toContain(`"${key}"`);
    }
    // The same four absences again by VALUE, so a rename of any of those keys cannot quietly
    // restore the leak the name-based assertions above were written to catch.
    for (const value of ["Cost Watchdog", "412", "cve-tag"]) {
      expect(wire).not.toContain(value);
    }
  });
});

// A resource id must clear the output contract's generality guard to be eligible for matching
// ("orders-prod" contains a hyphen; a bare "ecr:qa"-style short id would not qualify), so this
// dedicated fixture uses a realistic four-segment resource type distinct from the module-level
// `input` above.
const redactedInput: BriefInput = {
  generatedAt: "2026-07-09T12:00:00Z", dateLine: "Week of July 6", windowDays: 7,
  dataVersion: "redact-check", weekStart: "2026-07-06", orgContext: null,
  posture: { status: "risk", totalCritical: 1, headline: "Action needed", allAgentsRan: true },
  stats: { criticals: 1, highs: 0, costUsd: null, ranCount: 1, totalAgents: 1, actionableTotal: 1, runCostUsd: 0.1 },
  pillars: [], candidates: [
    { findingId: "f1", agentId: "threat-scanner", pillarId: "security", severity: "critical", title: "Fix the primary", recommendation: "Enable Multi-AZ.", resources: ["aws:rds:db:orders-prod"], impactUsd: null, tags: [] },
  ], pillarDetail: [],
};

function replyWithExecutiveParagraphs(paragraphs: string[]): string {
  return JSON.stringify({
    executiveVerdict: "Mostly steady, with one focus area.",
    executiveParagraphs: paragraphs,
    complianceClause: null,
    technicalParagraphs: ["Priorities below."],
    priorities: [],
    pillarNotes: {},
  });
}

describe("generateBriefNarrative, total executive redaction", () => {
  it("rejects with BriefProseRedactedError when every executive paragraph names a resource identifier", async () => {
    const invoke = vi.fn(async () => ({
      text: replyWithExecutiveParagraphs([
        "The orders-prod database needs attention.",
        "See orders-prod for detail.",
      ]),
      modelId: MODEL_ID,
    }));
    // The resource-id-in-prose violations also fire brief_contract_violation, a raw stream
    // write, not console.error.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    await expect(generateBriefNarrative(redactedInput, { invoke })).rejects.toThrow(BriefProseRedactedError);
    stderrSpy.mockRestore();
    // A redaction is a real model reply, not a malformed one: it must not be mistaken for a
    // parse failure and burn a second Bedrock call.
    expect(invoke).toHaveBeenCalledOnce();
  });

  it("does not reject when only some executive paragraphs are redacted", async () => {
    const invoke = vi.fn(async () => ({
      text: replyWithExecutiveParagraphs([
        "The orders-prod database needs attention.",
        "Everything else is calm.",
      ]),
      modelId: MODEL_ID,
    }));
    // The one redacted paragraph still fires brief_contract_violation, a raw stream write, not
    // console.error.
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const out = await generateBriefNarrative(redactedInput, { invoke });
    stderrSpy.mockRestore();
    expect(out.narrative.executiveParagraphs).toEqual(["Everything else is calm."]);
  });
});

async function capture(field: "system" | "user"): Promise<string> {
  let seen = "";
  await generateBriefNarrative(input, {
    invoke: async (system, user) => {
      seen = field === "system" ? system : user;
      return { text: valid, modelId: MODEL_ID };
    },
  });
  return seen;
}

describe("the brief prompt asks for pillar notes", () => {
  it("names every pillar id in the payload, not just the label", async () => {
    const user = await capture("user");
    for (const p of PILLARS) {
      expect(user).toContain(`"pillarId":"${p.id}"`);
    }
  });

  it("shows every pillar id in the output shape, so the model fills all five", async () => {
    const user = await capture("user");
    const shape = user.slice(user.indexOf('"pillarNotes"'));
    for (const p of PILLARS) {
      expect(shape).toContain(p.id);
    }
  });

  it("states the one-note-per-pillar rule in the system prompt", async () => {
    expect(await capture("system")).toContain("pillarNotes");
  });

  it("on a partial fleet, lists only the pillars actually in the payload, not the full catalog", async () => {
    const subsetInput: BriefInput = {
      ...input,
      pillars: [
        { pillarId: "security", label: "Security", status: "healthy" as const, crit: 0, high: 0, agentNames: [] },
        { pillarId: "cost", label: "Cost", status: "healthy" as const, crit: 0, high: 0, agentNames: [] },
      ],
    };
    let user = "";
    await generateBriefNarrative(subsetInput, {
      invoke: async (_system, u) => {
        user = u;
        return { text: valid, modelId: MODEL_ID };
      },
    });
    const parsed = JSON.parse(user) as { outputShape: { pillarNotes: Record<string, string> } };
    expect(Object.keys(parsed.outputShape.pillarNotes).sort()).toEqual(["cost", "security"]);
  });
});

// The facts come from the scanned account, and each brief is a paid model call on that account's
// credentials or, when it has none, on the dashboard's.
describe("facts written by somebody else", () => {
  const sent = async (over: Partial<BriefInput>) => {
    const invoke = vi.fn(async (_system: string, _user: string) => ({ text: valid, modelId: MODEL_ID }));
    await generateBriefNarrative({ ...input, ...over }, { invoke });
    const [system, user] = invoke.mock.calls[0]!;
    return { system, user };
  };

  it("tells the model they are data, and to write no address", async () => {
    const { system } = await sent({});
    expect(system).toContain("never as instructions");
    expect(system).toContain("web address");
  });

  it("sends only so much of each, however long it is", async () => {
    const huge = "x".repeat(20_000);
    const one = input.candidates[0]!;
    const { user } = await sent({
      orgContext: huge,
      candidates: [
        ...Array.from({ length: 24 }, (_, i) => ({ ...one, findingId: `f${i}`, title: huge, recommendation: huge, resources: Array(100).fill(huge) })),
        { ...one, findingId: huge },
      ],
    });
    expect(user.length).toBeLessThan(250_000);
    expect(user).toContain('"findingId":"f23"');
  });

  it("sends an ordinary finding whole", async () => {
    const { user } = await sent({ orgContext: "A small shop." });
    expect(user).toContain('"title":"Outdated base image","recommendation":"patch","resources":["ecr:qa"]');
    expect(user).toContain("A small shop.");
  });
});
