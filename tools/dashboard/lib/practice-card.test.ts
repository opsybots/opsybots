// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildPracticeCard } from "./practice-card";
import type { PracticeRow, PracticeStatus } from "./practices";
import type { PillarId } from "./pillars";

function row(pillarId: PillarId, status: PracticeStatus, id: string): PracticeRow {
  return {
    id,
    label: id,
    why: "",
    pillarId,
    references: [],
    status,
    // A not_checked row has no states at all, which is what everyPracticeUnchecked keys off.
    states:
      status === "not_checked"
        ? []
        : [
            {
              agentId: "a",
              agentLabel: "A",
              check: id,
              region: "us-east-1",
              status: "pass",
              findingsCount: 0,
              worstSeverity: null,
            },
          ],
    agentsWithoutData: [],
    checksNotRun: [],
  };
}

const rows = [
  row("security", "in_place", "s1"),
  row("security", "in_place", "s2"),
  row("security", "gap", "s3"),
  row("cost", "accepted", "c1"),
  row("cost", "not_verified", "c2"),
  row("operations", "not_checked", "o1"),
];

describe("buildPracticeCard", () => {
  it("counts the denominator as what was actually checked, excluding both unverifiable kinds", () => {
    // in_place 2 + gap 1 + accepted 1 = 4. not_verified and not_checked are neither passes nor
    // failures, so they are outside the score entirely rather than folded into either side.
    const view = buildPracticeCard(rows);
    expect(view.checked).toBe(4);
    expect(view.notVerified).toBe(1);
    expect(view.notChecked).toBe(1);
  });

  it("always emits three arcs in ring order, zero counts included, so the legend never reorders", () => {
    const view = buildPracticeCard([row("security", "in_place", "s1")]);
    expect(view.arcs.map((a) => a.key)).toEqual(["inPlace", "gaps", "accepted"]);
    expect(view.arcs.map((a) => a.count)).toEqual([1, 0, 0]);
  });

  it("labels one gap in the singular", () => {
    expect(buildPracticeCard(rows).arcs.map((a) => a.label)).toEqual([
      "2 with no gaps",
      "1 gap",
      "1 accepted",
    ]);
    expect(
      buildPracticeCard([row("security", "gap", "a"), row("security", "gap", "b")]).arcs[1]!.label,
    ).toBe("2 gaps");
  });

  it("measures each pillar in practices, over that pillar's own checked count", () => {
    // Order and labels come from groupPracticesByPillar, the same function /practices groups with,
    // so the card cannot drift from the page it summarises.
    expect(buildPracticeCard(rows).pillars).toEqual([
      { pillarId: "security", label: "Security", inPlace: 2, checked: 3 },
      { pillarId: "operations", label: "Operations", inPlace: 0, checked: 0 },
      { pillarId: "cost", label: "Cost", inPlace: 0, checked: 1 },
    ]);
  });

  it("flags a fleet that predates checks[] rather than painting the whole catalog red", () => {
    const view = buildPracticeCard([row("security", "not_checked", "s1")]);
    expect(view.unavailable).toBe(true);
    expect(view.checked).toBe(0);
  });

  it("is not unavailable as soon as anything reported", () => {
    expect(buildPracticeCard(rows).unavailable).toBe(false);
  });
});
