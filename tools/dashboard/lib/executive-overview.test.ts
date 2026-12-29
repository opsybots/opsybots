// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  buildExecTiles,
  execTotals,
  execPracticeLine,
  execPracticeTotal,
  NOTHING_URGENT,
  PARTLY_CHECKED,
  OUT_OF_DATE,
} from "./executive-overview";
import type { PillarCardView } from "./pillar-cards";
import type { PracticeCardView } from "./practice-card";
import { STATUS_LABEL } from "./pillars";

function card(over: Partial<PillarCardView> = {}): PillarCardView {
  return {
    id: "security",
    label: "Security",
    href: "/fleet?pillar=security",
    status: "healthy",
    deployed: true,
    allAgentsRan: true,
    allAgentsCurrent: true,
    allAgentsVerified: true,
    hero: { value: "Healthy", label: "" },
    heroTone: "neutral",
    severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    findingsCount: 0,
    agentCount: 1,
    regionCount: 1,
    lastRunRelative: "2h ago",
    agents: [],
    ...over,
  };
}

function sev(critical: number, high: number, medium = 0) {
  return { critical, high, medium, low: 0, info: 0 };
}

describe("buildExecTiles", () => {
  it("keeps the pillar order it is given and carries each pillar's own link", () => {
    const tiles = buildExecTiles([
      card({ id: "security", label: "Security", href: "/fleet?pillar=security" }),
      card({ id: "cost", label: "Cost", href: "/fleet?pillar=cost" }),
    ]);
    expect(tiles.map((t) => t.id)).toEqual(["security", "cost"]);
    expect(tiles[1]!.href).toBe("/fleet?pillar=cost");
  });

  it("leads an at-risk pillar with its critical count, in the pillar card's own status word", () => {
    const [t] = buildExecTiles([card({ status: "risk", severityCounts: sev(3, 7) })]);
    expect(t!.tone).toBe("risk");
    expect(t!.statusLabel).toBe(STATUS_LABEL.risk);
    expect(t!.figure).toEqual({ value: "3", unit: null, label: "critical issues" });
  });

  it("leads with high-severity issues when nothing is critical, singular for one", () => {
    const [t] = buildExecTiles([card({ status: "attention", severityCounts: sev(0, 1, 4) })]);
    expect(t!.tone).toBe("attention");
    expect(t!.statusLabel).toBe(STATUS_LABEL.attention);
    expect(t!.figure).toEqual({ value: "1", unit: null, label: "high-severity issue" });
  });

  it("reads a fully scanned clean pillar as Healthy with a zero", () => {
    const [t] = buildExecTiles([card({ severityCounts: { ...sev(0, 0), info: 5 } })]);
    expect(t!.tone).toBe("healthy");
    expect(t!.statusLabel).toBe(STATUS_LABEL.healthy);
    expect(t!.figure).toEqual({ value: "0", unit: null, label: "critical or high issues" });
  });

  it("is not Healthy, nor green, while a medium or low finding is open, and leads with the count", () => {
    const tiles = buildExecTiles([
      card({ id: "security", severityCounts: sev(0, 0, 5) }),
      card({ id: "operations", severityCounts: { ...sev(0, 0), low: 1, info: 3 } }),
    ]);
    for (const t of tiles) {
      expect(t.tone).toBe("muted");
      expect(t.statusLabel).toBe(NOTHING_URGENT);
    }
    expect(tiles[0]!.figure).toEqual({ value: "5", unit: null, label: "medium or low issues" });
    expect(tiles[1]!.figure).toEqual({ value: "1", unit: null, label: "medium or low issue" });
  });

  it("says a scan is incomplete or old before it says nothing is urgent", () => {
    const severityCounts = sev(0, 0, 2);
    const [never, stale] = buildExecTiles([
      card({ severityCounts, allAgentsRan: false }),
      card({ severityCounts, allAgentsCurrent: false }),
    ]);
    expect(never!.statusLabel).toBe(PARTLY_CHECKED);
    expect(stale!.statusLabel).toBe(OUT_OF_DATE);
  });

  // The same overclaim PillarCard withholds its badge for: a clean result from a pillar where an
  // agent never ran, ran too long ago, or could not verify a check is not a clean scan.
  it("never calls a partly scanned pillar Healthy, and never tints it green", () => {
    const tiles = buildExecTiles([
      card({ id: "security", allAgentsRan: false }),
      card({ id: "cost", allAgentsVerified: false }),
      card({ id: "availability", allAgentsCurrent: false }),
    ]);
    for (const t of tiles) {
      expect(t.tone).toBe("muted");
      expect(t.statusLabel).not.toBe(STATUS_LABEL.healthy);
      expect(t.figure?.value).toBe("0");
    }
    expect(tiles[0]!.statusLabel).toBe(PARTLY_CHECKED);
    expect(tiles[1]!.statusLabel).toBe(PARTLY_CHECKED);
    expect(tiles[2]!.statusLabel).toBe(OUT_OF_DATE);
  });

  it("says Partly checked rather than Out of date when an agent has never run at all", () => {
    const [t] = buildExecTiles([card({ allAgentsRan: false, allAgentsCurrent: false })]);
    expect(t!.statusLabel).toBe(PARTLY_CHECKED);
  });

  it("states no figure for a failed scan with nothing countable, since a zero would read as clean", () => {
    const [t] = buildExecTiles([card({ status: "failed" })]);
    expect(t!.tone).toBe("risk");
    expect(t!.statusLabel).toBe(STATUS_LABEL.failed);
    expect(t!.figure).toBeNull();
    expect(t!.detail).toBe("The latest scan did not finish.");
  });

  it("still counts what a failed scan did report", () => {
    const [t] = buildExecTiles([card({ status: "failed", severityCounts: sev(0, 2) })]);
    expect(t!.figure).toEqual({ value: "2", unit: null, label: "high-severity issues" });
  });

  it("states no figure for a pillar whose agents have never run", () => {
    const [t] = buildExecTiles([card({ status: "none", allAgentsRan: false })]);
    expect(t!.tone).toBe("muted");
    expect(t!.statusLabel).toBe(STATUS_LABEL.none);
    expect(t!.figure).toBeNull();
    expect(t!.detail).toBe("No scan has run yet.");
  });

  it("sends an undeployed pillar to connections, with no figure", () => {
    const [t] = buildExecTiles([
      card({ deployed: false, status: "none", hero: { value: "No runs", label: "" } }),
    ]);
    expect(t!.deployed).toBe(false);
    expect(t!.href).toBe("/accounts");
    expect(t!.statusLabel).toBe("No runs");
    expect(t!.figure).toBeNull();
    expect(t!.detail).toBe("No agent for this pillar has run in this account. An admin can turn one on.");
  });

  it("leads the cost pillar with the savings figure, its unit split off, whatever its status", () => {
    const [t] = buildExecTiles([
      card({
        id: "cost",
        status: "attention",
        severityCounts: sev(0, 1),
        hero: { value: "$1,240/mo", label: "identified" },
        heroTone: "cost",
      }),
    ]);
    expect(t!.tone).toBe("attention");
    expect(t!.figure).toEqual({ value: "$1,240", unit: "/mo", label: "savings identified" });
    expect(t!.figureTone).toBe("cost");
  });

  it("falls back to severity on the cost pillar when no savings figure was parsed", () => {
    const [t] = buildExecTiles([card({ id: "cost", status: "attention", severityCounts: sev(0, 2) })]);
    expect(t!.figure).toEqual({ value: "2", unit: null, label: "high-severity issues" });
    expect(t!.figureTone).toBe("attention");
  });
});

describe("execTotals", () => {
  it("sums critical and high across deployed pillars only", () => {
    const t = execTotals([
      card({ status: "risk", severityCounts: sev(2, 5) }),
      card({ status: "attention", severityCounts: sev(0, 4) }),
      card({ deployed: false, status: "none" }),
    ]);
    expect(t.critical).toBe(2);
    expect(t.high).toBe(9);
  });
});

describe("execPracticeLine", () => {
  const view = (over: Partial<PracticeCardView> = {}): PracticeCardView => ({
    checked: 46,
    arcs: [
      { key: "inPlace", count: 33, label: "33 with no gaps" },
      { key: "gaps", count: 13, label: "13 gaps" },
      { key: "accepted", count: 0, label: "0 accepted" },
    ],
    notVerified: 0,
    notChecked: 0,
    pillars: [
      { pillarId: "security", label: "Security", inPlace: 23, checked: 31 },
      { pillarId: "cost", label: "Cost", inPlace: 0, checked: 0 },
    ],
    unavailable: false,
    ...over,
  });

  it("reads one pillar's own line", () => {
    expect(execPracticeLine(view(), "security")).toEqual({ inPlace: 23, checked: 31 });
  });

  it("returns a zero-checked line as it is, so the tile can say nothing was checked", () => {
    expect(execPracticeLine(view(), "cost")).toEqual({ inPlace: 0, checked: 0 });
  });

  it("returns null for a pillar the card has no line for", () => {
    expect(execPracticeLine(view(), "performance")).toBeNull();
  });

  it("returns null when the fleet predates the checks field", () => {
    expect(execPracticeLine(view({ unavailable: true }), "security")).toBeNull();
  });

  it("totals in place over CHECKED, the ring's own denominator", () => {
    expect(execPracticeTotal(view())).toEqual({ inPlace: 33, checked: 46 });
    expect(execPracticeTotal(view({ unavailable: true }))).toBeNull();
  });
});
