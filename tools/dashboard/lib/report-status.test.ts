// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  currentWeekStatus,
  formatGeneratedAt,
  statusCopy,
  canRegenerateReport,
  regenerateLanded,
  type CurrentWeekStatus,
} from "./report-status";
import { dataVersionOf } from "./brief-input";
import type { AgentView } from "./pillars";
import type { ReportModel } from "./brief-compose";

function view(agentId: string, displayName: string, runs: Array<[string, string]>): AgentView {
  return {
    agentId,
    displayName,
    regionRuns: runs.map(([run_id, run_started_at]) => ({ run_id, run_started_at })),
  } as unknown as AgentView;
}

const VIEWS = [
  view("cost-watchdog", "Cost Watchdog", [["c1", "2026-09-21T06:00:00Z"]]),
  view("drift-watcher", "Drift Watcher", [["d2", "2026-09-23T03:00:00Z"]]),
];

function snap(over: Partial<ReportModel> = {}): ReportModel {
  return {
    generatedAt: "2026-09-22T09:12:00Z",
    dataVersion: dataVersionOf(VIEWS),
    degraded: false,
    ...over,
  } as unknown as ReportModel;
}

describe("currentWeekStatus", () => {
  it("is missing when nothing is archived for this week", () => {
    expect(currentWeekStatus(null, VIEWS)).toEqual({ kind: "missing" });
  });

  it("is current exactly when the snapshot's dataVersion matches the header tier's", () => {
    expect(currentWeekStatus(snap(), VIEWS)).toEqual({ kind: "current", generatedAt: "2026-09-22T09:12:00Z" });
  });

  it("is degraded whenever the snapshot is, even at the current dataVersion", () => {
    expect(currentWeekStatus(snap({ degraded: true }), VIEWS)).toEqual({
      kind: "degraded",
      generatedAt: "2026-09-22T09:12:00Z",
    });
  });

  it("is stale on a dataVersion mismatch, naming only agents with a run newer than the snapshot", () => {
    expect(currentWeekStatus(snap({ dataVersion: "older" }), VIEWS)).toEqual({
      kind: "stale",
      generatedAt: "2026-09-22T09:12:00Z",
      newerAgents: ["Drift Watcher"],
    });
  });

  it("is stale with NO agents when the version moved for another reason (a schema bump, a removed agent)", () => {
    const s = currentWeekStatus(snap({ dataVersion: "older", generatedAt: "2026-09-23T12:00:00Z" }), VIEWS);
    expect(s).toEqual({ kind: "stale", generatedAt: "2026-09-23T12:00:00Z", newerAgents: [] });
  });

  it("is unsaved, not missing, when nothing is archived because the last generation could not be saved (#657)", () => {
    // "missing" tells a customer the report hasn't been generated yet and will appear within
    // minutes, which is false while every save is failing.
    expect(currentWeekStatus(null, VIEWS, { saveFailed: true })).toEqual({ kind: "unsaved" });
    expect(currentWeekStatus(null, VIEWS, { saveFailed: false })).toEqual({ kind: "missing" });
  });

  it("lets an archived snapshot win over an earlier save failure (#657)", () => {
    expect(currentWeekStatus(snap(), VIEWS, { saveFailed: true })).toEqual({
      kind: "current",
      generatedAt: "2026-09-22T09:12:00Z",
    });
  });

  it("names no agents rather than guessing when generatedAt is unreadable", () => {
    const s = currentWeekStatus(snap({ dataVersion: "older", generatedAt: "garbage" }), VIEWS);
    expect(s).toMatchObject({ kind: "stale", newerAgents: [] });
  });
});

describe("formatGeneratedAt", () => {
  it("renders a fixed UTC form, so the server render is deterministic", () => {
    expect(formatGeneratedAt("2026-09-23T09:12:00Z")).toBe("Wed 23 Sep, 09:12 UTC");
    expect(formatGeneratedAt("2026-01-05T00:07:00Z")).toBe("Mon 5 Jan, 00:07 UTC");
  });

  it("does not throw on an unreadable stamp", () => {
    expect(formatGeneratedAt("garbage")).toBe("at an unknown time");
  });
});

describe("statusCopy", () => {
  const all: CurrentWeekStatus[] = [
    { kind: "missing" },
    { kind: "current", generatedAt: "2026-09-23T09:12:00Z" },
    { kind: "stale", generatedAt: "2026-09-23T09:12:00Z", newerAgents: ["Drift Watcher"] },
    { kind: "stale", generatedAt: "2026-09-23T09:12:00Z", newerAgents: [] },
    { kind: "degraded", generatedAt: "2026-09-23T09:12:00Z" },
    { kind: "unsaved" },
  ];

  it("offers an action for every state except current (spec D1)", () => {
    expect(all.map((s) => statusCopy(s).action)).toEqual([
      "Generate now",
      null,
      "Regenerate",
      "Regenerate",
      "Retry now",
      "Retry now",
    ]);
  });

  it("says an unsaved report could not be saved, never that it has not been generated (#657)", () => {
    const { text } = statusCopy({ kind: "unsaved" });
    expect(text).toContain("couldn't be saved");
    expect(text).toContain("findings bucket");
    expect(text).not.toContain("hasn't been generated");
  });

  it("names the agents with newer results, joined naturally", () => {
    const names = (n: string[]) =>
      statusCopy({ kind: "stale", generatedAt: "2026-09-23T09:12:00Z", newerAgents: n }).text;
    expect(names(["Drift Watcher"])).toContain("new results from Drift Watcher since then");
    expect(names(["A", "B"])).toContain("from A and B since");
    expect(names(["A", "B", "C"])).toContain("from A, B and C since");
    expect(names([])).toContain("Out of date");
  });

  it("says when the report was generated", () => {
    expect(statusCopy(all[1]!).text).toBe("This week's report was generated Wed 23 Sep, 09:12 UTC. Up to date.");
  });

  it("uses no em dashes anywhere", () => {
    for (const s of all) expect(statusCopy(s).text).not.toContain("—");
  });
});

describe("canRegenerateReport (spec D2)", () => {
  const base = { accountId: "111122223333", functionConfigured: true };
  it("allows editor and admin, never viewer", () => {
    expect(canRegenerateReport({ ...base, role: "viewer" })).toBe(false);
    expect(canRegenerateReport({ ...base, role: "editor" })).toBe(true);
    expect(canRegenerateReport({ ...base, role: "admin" })).toBe(true);
  });
  it("never without an account or when the jobs function is not configured", () => {
    expect(canRegenerateReport({ ...base, role: "admin", accountId: null })).toBe(false);
    expect(canRegenerateReport({ ...base, role: "admin", functionConfigured: false })).toBe(false);
  });
});

describe("regenerateLanded", () => {
  it("is done only when a snapshot exists and differs from the baseline", () => {
    expect(regenerateLanded(null, null)).toBe(false);
    expect(regenerateLanded(null, "2026-09-23T09:12:00Z")).toBe(true);
    expect(regenerateLanded("2026-09-23T09:12:00Z", "2026-09-23T09:12:00Z")).toBe(false);
    expect(regenerateLanded("2026-09-23T09:12:00Z", "2026-09-23T09:14:00Z")).toBe(true);
  });
});
