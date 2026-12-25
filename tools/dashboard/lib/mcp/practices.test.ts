// SPDX-License-Identifier: Apache-2.0
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { OpenedAccount } from "./accounts";
import { PRACTICES } from "@/lib/practices.generated";
import { rollupPractices, type PracticeRow } from "@/lib/practices";

const state = vi.hoisted(() => ({
  rows: [] as unknown[],
  views: [] as unknown[],
  suppressionsUnread: [] as string[],
  calls: 0,
}));

vi.mock("@/lib/practices-load", () => ({
  loadLivePractices: vi.fn(async () => {
    state.calls += 1;
    return { rows: state.rows, views: state.views, suppressionsUnread: state.suppressionsUnread };
  }),
}));

import { checkBestPractices, getBestPractice } from "./practices";

const NOW = new Date("2026-11-21T12:00:00Z");
const account = { id: "111122223333", label: "Prod", enabledAgents: null, ctx: {} } as unknown as OpenedAccount;

interface ViewIn {
  agentId: string;
  regionRuns: unknown[];
  runsReadFailed?: boolean;
}

function mockViews(views: ViewIn[]): void {
  const full = views.map((v) => ({
    displayName: v.agentId,
    stateReadFailed: false,
    schedules: [],
    lambda: { exists: true },
    ...v,
  }));
  state.views = full;
  state.rows = rollupPractices(full as never);
}

function mockRows(rows: { id: string; status: PracticeRow["status"]; unread?: Record<string, number> }[]): void {
  state.views = [];
  state.rows = rows.map((r) => {
    const p = PRACTICES.find((x) => x.id === r.id)!;
    return {
      id: p.id,
      label: p.label,
      why: p.why,
      pillarId: p.pillarId,
      references: p.references,
      status: r.status,
      states: r.unread
        ? [{ agentId: "security-scanner", agentLabel: "s", check: "c", region: "us-east-1", status: "error", findingsCount: 0, worstSeverity: null, unread: r.unread }]
        : [],
      agentsWithoutData: [],
      checksNotRun: [],
    };
  });
}

function runWith(check: string, status: string) {
  return {
    scope: { aws_region: "us-east-1" },
    run_started_at: "2026-11-21T06:00:00Z",
    run_status: "success",
    checks: [{ name: check, status, findings_count: status === "fail" ? 1 : 0, worst_severity: null, unread: {} }],
  };
}

beforeEach(() => {
  state.rows = [];
  state.views = [];
  state.suppressionsUnread = [];
  state.calls = 0;
});

describe("checkBestPractices", () => {
  it("calls a practice not verified, never not checked, when its only agent could not be read", async () => {
    mockViews([{ agentId: "security-scanner", regionRuns: [], runsReadFailed: true }]);
    const answer = await checkBestPractices(account, {}, NOW);
    expect(answer.practices.find((p) => p.id === "cloudtrail-all-regions")).toMatchObject({
      status: "not_verified",
      unreadable_agents: ["security-scanner"],
    });
    expect(answer.totals.not_verified).toBeGreaterThan(0);
  });

  it("makes the totals add up to the number of rows, and moves a row out of not checked when it becomes not verified", async () => {
    mockViews([]);
    const before = await checkBestPractices(account, {}, NOW);
    const sum = (t: Record<string, number>) => Object.values(t).reduce((a, b) => a + b, 0);
    expect(sum(before.totals)).toBe(PRACTICES.length);
    expect(before.totals.not_checked).toBe(PRACTICES.length);

    mockViews([{ agentId: "security-scanner", regionRuns: [], runsReadFailed: true }]);
    const after = await checkBestPractices(account, {}, NOW);
    const changed = after.practices.filter((p) => p.status === "not_verified").length;
    expect(changed).toBeGreaterThan(0);
    expect(sum(after.totals)).toBe(PRACTICES.length);
    expect(after.totals.not_verified).toBe(changed);
    expect(after.totals.not_checked).toBe(PRACTICES.length - changed);
  });

  it("leaves a practice not checked when its agent is simply not deployed", async () => {
    mockViews([]);
    const answer = await checkBestPractices(account, {}, NOW);
    const p = answer.practices.find((x) => x.id === "cloudtrail-all-regions")!;
    expect(p.status).toBe("not_checked");
    expect(p.unreadable_agents).toBeUndefined();
  });

  it("names the permission that was refused", async () => {
    mockRows([{ id: "cloudtrail-all-regions", status: "not_verified", unread: { "cloudtrail:GetTrailStatus": 2 } }]);
    const [p] = (await checkBestPractices(account, { status: "not_verified" }, NOW)).practices;
    expect(p!.missing_permissions).toEqual([
      { action: "cloudtrail:GetTrailStatus", resources: 2, regions: ["us-east-1"] },
    ]);
  });

  it("names the permission on a gap too, and omits the field when nothing was refused", async () => {
    mockRows([
      { id: "cloudtrail-all-regions", status: "gap", unread: { "cloudtrail:GetTrailStatus": 1 } },
      { id: "vpc-flow-logs", status: "in_place" },
    ]);
    const { practices } = await checkBestPractices(account, {}, NOW);
    expect(practices.find((p) => p.id === "cloudtrail-all-regions")!.missing_permissions).toHaveLength(1);
    expect(practices.find((p) => p.id === "vpc-flow-logs")).not.toHaveProperty("missing_permissions");
  });

  it("names the unreadable agent of a practice with one readable and one unreadable agent", async () => {
    const p = PRACTICES.find((x) => new Set(x.checks.map((c) => c.agent)).size > 1)!;
    const [a, b] = [...new Set(p.checks.map((c) => c.agent))];
    mockViews([
      { agentId: a!, regionRuns: p.checks.filter((c) => c.agent === a).length ? [runWith(p.checks.find((c) => c.agent === a)!.check, "pass")] : [] },
      { agentId: b!, regionRuns: [], runsReadFailed: true },
    ]);
    const got = (await checkBestPractices(account, {}, NOW)).practices.find((x) => x.id === p.id)!;
    expect(got.status).toBe("not_verified");
    expect(got.unreadable_agents).toEqual([b]);
  });

  it("keeps a gap a gap and still names the unreadable agent", async () => {
    const p = PRACTICES.find((x) => new Set(x.checks.map((c) => c.agent)).size > 1)!;
    const [a, b] = [...new Set(p.checks.map((c) => c.agent))];
    mockViews([
      { agentId: a!, regionRuns: [runWith(p.checks.find((c) => c.agent === a)!.check, "fail")] },
      { agentId: b!, regionRuns: [], runsReadFailed: true },
    ]);
    const got = (await checkBestPractices(account, {}, NOW)).practices.find((x) => x.id === p.id)!;
    expect(got).toMatchObject({ status: "gap", unreadable_agents: [b] });
  });

  it("does not change the totals when only the status filter changes, and matches the live rows otherwise", async () => {
    mockViews([
      { agentId: "security-scanner", regionRuns: [runWith("cloudtrail_posture", "fail")] },
      { agentId: "reliability-scanner", regionRuns: [], runsReadFailed: true },
    ]);
    const all = await checkBestPractices(account, {}, NOW);
    const gaps = await checkBestPractices(account, { status: "gap" }, NOW);
    expect(gaps.totals).toEqual(all.totals);
    expect(gaps.practices.every((p) => p.status === "gap")).toBe(true);
    const live = state.rows as PracticeRow[];
    for (const s of ["gap", "accepted", "in_place"] as const) {
      expect(all.totals[s]).toBe(live.filter((r) => r.status === s).length);
    }
    expect(Object.values(all.totals).reduce((x, y) => x + y, 0)).toBe(live.length);
  });

  it("counts totals over the pillar asked for and lists in the page's order", async () => {
    mockViews([{ agentId: "security-scanner", regionRuns: [runWith("cloudtrail_posture", "fail")] }]);
    const sec = await checkBestPractices(account, { pillar: "security" }, NOW);
    const n = PRACTICES.filter((p) => p.pillarId === "security").length;
    expect(Object.values(sec.totals).reduce((x, y) => x + y, 0)).toBe(n);
    expect(sec.practices).toHaveLength(n);
    expect(sec.practices[0]!.status).toBe("gap");
  });

  it("adds the scan report", async () => {
    mockViews([{ agentId: "security-scanner", regionRuns: [], runsReadFailed: true }]);
    const answer = await checkBestPractices(account, {}, NOW);
    expect(answer.account).toEqual({ id: "111122223333", label: "Prod" });
    expect(answer.scans.find((s) => s.agent === "security-scanner")!.result).toBe("unreadable");
    expect(answer.warnings.length).toBeGreaterThan(0);
  });
});

describe("getBestPractice", () => {
  it("refuses an unknown practice", () => {
    expect(() => getBestPractice("nope")).toThrow(
      "No best practice has the ID nope. Call check_best_practices to see them.",
    );
  });

  it("cuts a long id in the refusal", () => {
    expect(() => getBestPractice("x".repeat(100))).toThrow(`ID ${"x".repeat(64)}. Call`);
  });

  it("returns the catalog entry with its references and makes no load", () => {
    const p = getBestPractice("cloudtrail-all-regions");
    expect(p.references).toEqual([
      { framework: "cis-aws-3.0", id: "3.1" },
      { framework: "fsbp", id: "CloudTrail.1" },
    ]);
    expect(p.checks).toEqual([{ agent: "security-scanner", check: "cloudtrail_posture" }]);
    expect(p.pillar).toBe("security");
    expect(state.calls).toBe(0);
  });
});
