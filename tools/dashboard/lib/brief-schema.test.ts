// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { BriefNarrative } from "./brief-schema";

function base() {
  return {
    executiveVerdict: "Steady.",
    executiveParagraphs: ["p1"],
    complianceClause: null,
    technicalParagraphs: ["intro"],
    priorities: [] as { title: string; rationale: string; findingIds: string[] }[],
    pillarNotes: {},
  };
}

const priority = (i: number) => ({ title: `t${i}`, rationale: `r${i}`, findingIds: [`f${i}`] });

describe("BriefNarrative schema", () => {
  it("keeps 4 executive paragraphs", () => {
    const out = BriefNarrative.parse({ ...base(), executiveParagraphs: ["a", "b", "c", "d"] });
    expect(out.executiveParagraphs).toEqual(["a", "b", "c", "d"]);
  });

  it("trims more than 5 executive paragraphs instead of rejecting", () => {
    const out = BriefNarrative.parse({
      ...base(),
      executiveParagraphs: ["a", "b", "c", "d", "e", "f", "g"],
    });
    expect(out.executiveParagraphs).toEqual(["a", "b", "c", "d", "e"]);
  });

  it("still requires at least one executive paragraph", () => {
    expect(() => BriefNarrative.parse({ ...base(), executiveParagraphs: [] })).toThrow();
  });

  it("keeps every priority, because only composeReport knows which are the most severe", () => {
    const out = BriefNarrative.parse({
      ...base(),
      priorities: [1, 2, 3, 4, 5, 6, 7, 8].map(priority),
    });
    expect(out.priorities).toHaveLength(8);
  });

  it("trims more than 5 technical paragraphs instead of rejecting", () => {
    const out = BriefNarrative.parse({
      ...base(),
      technicalParagraphs: ["a", "b", "c", "d", "e", "f"],
    });
    expect(out.technicalParagraphs).toEqual(["a", "b", "c", "d", "e"]);
  });

  it("still requires at least one technical paragraph", () => {
    expect(() => BriefNarrative.parse({ ...base(), technicalParagraphs: [] })).toThrow();
  });
});
