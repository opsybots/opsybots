// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { AgentRun } from "@/lib/schema/findings";
import {
  everyPracticeUnchecked,
  rollupPractices,
  summarizePractices,
  checkNameOf,
  applyLivePractices,
  agentRegionKey,
  findingsForPractice,
  type PracticeSource,
} from "@/lib/practices";
import { DEMO_RUNS, DEMO_NOW, DEMO_SUPPRESSIONS } from "./sample-runs";
import { overlaySuppressions } from "@/lib/suppression-overlay";

describe("DEMO_RUNS", () => {
  it("are all schema-valid AgentRuns", () => {
    for (const run of DEMO_RUNS) expect(() => AgentRun.parse(run)).not.toThrow();
  });
  it("cover all nine agents", () => {
    expect(new Set(DEMO_RUNS.map((r) => r.agent_id))).toEqual(
      new Set([
        "cost-watchdog",
        "iam-auditor",
        "security-scanner",
        "drift-watcher",
        "reliability-scanner",
        "performance-scanner",
        "commitment-scanner",
        "sunset-scanner",
        "threat-scanner",
      ]),
    );
  });
  it("have unique run_ids", () => {
    expect(new Set(DEMO_RUNS.map((r) => r.run_id)).size).toBe(DEMO_RUNS.length);
  });
  it("all run within 24h before DEMO_NOW so the demo Brief renders populated", () => {
    for (const run of DEMO_RUNS) {
      const t = new Date(run.run_started_at).getTime();
      expect(DEMO_NOW.getTime() - t).toBeGreaterThan(0);
      expect(DEMO_NOW.getTime() - t).toBeLessThan(24 * 60 * 60 * 1000);
    }
  });
});

/** The demo fleet as /practices sees it: one source per agent, one entry per region run. */
function demoSources(): PracticeSource[] {
  const byAgent = new Map<string, PracticeSource>();
  for (const run of DEMO_RUNS) {
    const source = byAgent.get(run.agent_id) ?? {
      agentId: run.agent_id,
      displayName: run.agent_id,
      regionRuns: [],
    };
    source.regionRuns.push({ scope: { aws_region: run.scope.aws_region }, checks: run.checks });
    byAgent.set(run.agent_id, source);
  }
  return [...byAgent.values()];
}

// /practices detects an un-upgraded fleet by `checks == null`, so a fixture without a `checks` block
// would show "upgrade your agents" instead of the page.
describe("DEMO_RUNS checks", () => {
  it("carry a check block on every run, so the page never shows the upgrade notice", () => {
    for (const run of DEMO_RUNS) expect(run.checks).not.toBeNull();
    expect(everyPracticeUnchecked(rollupPractices(demoSources()))).toBe(false);
  });

  it("gives drift-watcher an EMPTY block, since it has no scan plan rather than no data", () => {
    const drift = DEMO_RUNS.filter((r) => r.agent_id === "drift-watcher");
    expect(drift.length).toBeGreaterThan(0);
    for (const run of drift) expect(run.checks).toEqual([]);
  });

  // A demo that is all green teaches nothing, and one status never exercised is one nobody sees
  // before a customer does. The counts also prove the names RESOLVE against the real generated
  // catalog: an invented check name would leave these rows not_checked instead.
  it("resolve against the real catalog and cover a mix of statuses", () => {
    const counts = summarizePractices(rollupPractices(demoSources()));
    expect(counts.inPlace).toBeGreaterThan(0);
    expect(counts.gaps).toBeGreaterThan(0);
    expect(counts.accepted).toBeGreaterThan(0);
    expect(counts.notVerified).toBeGreaterThan(0);
  });

  it("uses every one of the four check statuses somewhere", () => {
    const statuses = new Set(DEMO_RUNS.flatMap((r) => (r.checks ?? []).map((c) => c.status)));
    expect(statuses).toEqual(new Set(["pass", "fail", "accepted", "error"]));
  });

  // The evidence link groups findings by their check: tag, so a tag naming a check the same run
  // does not declare would send "View the findings behind this" to an empty explorer.
  it("only tags findings with checks their own run declares", () => {
    for (const run of DEMO_RUNS) {
      const declared = new Set((run.checks ?? []).map((c) => c.name));
      for (const f of run.findings) {
        const check = checkNameOf(f);
        if (check === null) continue;
        expect({ run: run.run_id, check, declared: declared.has(check) }).toEqual({
          run: run.run_id,
          check,
          declared: true,
        });
      }
    }
  });

  it("keeps a failing check's tagged findings consistent with its recorded count", () => {
    for (const run of DEMO_RUNS) {
      for (const check of run.checks ?? []) {
        if (check.status !== "fail") continue;
        const tagged = run.findings.filter((f) => checkNameOf(f) === check.name);
        expect({ run: run.run_id, check: check.name, n: tagged.length }).toEqual({
          run: run.run_id,
          check: check.name,
          n: check.findings_count,
        });
      }
    }
  });
});

// #500: an accepted check with no tagged findings would land its "View the findings behind this"
// link on "No findings match these filters".
describe("DEMO_RUNS accepted checks", () => {
  const acceptedPairs = DEMO_RUNS.flatMap((run) =>
    (run.checks ?? []).filter((c) => c.status === "accepted").map((check) => ({ run, check })),
  );

  it("has at least one accepted check to reason about", () => {
    expect(acceptedPairs.length).toBeGreaterThan(0);
  });

  it("backs every accepted check with tagged findings the evidence link can show", () => {
    for (const { run, check } of acceptedPairs) {
      const tagged = run.findings.filter((f) => checkNameOf(f) === check.name);
      expect({ run: run.run_id, check: check.name, tagged: tagged.length }).toEqual({
        run: run.run_id,
        check: check.name,
        tagged: check.findings_count,
      });
    }
  });

  // An ack suppression coerces the stored severity to info and records the real one. Without the
  // original, the practice overlay reads the coerced info, filters the finding out as
  // non-actionable, and the row silently loses its accepted state. See lib/practices.ts.
  it("stores each accepted finding ack-suppressed, with its pre-suppression severity", () => {
    for (const { run, check } of acceptedPairs) {
      for (const f of run.findings.filter((x) => checkNameOf(x) === check.name)) {
        const meta = (f.metadata ?? {}) as Record<string, unknown>;
        const suppression = (meta.suppression ?? {}) as Record<string, unknown>;
        expect({ id: f.finding_id, severity: f.severity, suppressed: meta.suppressed }).toEqual({
          id: f.finding_id,
          severity: "info",
          suppressed: true,
        });
        expect(suppression.original_severity).not.toBe("info");
        expect(typeof suppression.original_severity).toBe("string");
      }
    }
  });

  // The display-time overlay re-derives suppressed from the CURRENT file, so a baked flag with no
  // matching entry flips the row to Gap and badges it "pending next run".
  it("has a real suppression entry behind every baked-suppressed finding", () => {
    for (const { run, check } of acceptedPairs) {
      const entries = DEMO_SUPPRESSIONS[run.agent_id] ?? [];
      for (const f of run.findings.filter((x) => checkNameOf(x) === check.name)) {
        expect({ id: f.finding_id, covered: entries.some((e) => e.finding_id === f.finding_id) }).toEqual(
          { id: f.finding_id, covered: true },
        );
      }
    }
  });

  it("writes no suppression for a finding the fixtures do not contain", () => {
    const ids = new Set(DEMO_RUNS.flatMap((r) => r.findings.map((f) => f.finding_id)));
    for (const entries of Object.values(DEMO_SUPPRESSIONS)) {
      for (const e of entries) expect({ id: e.finding_id, known: ids.has(e.finding_id) }).toEqual({ id: e.finding_id, known: true });
    }
  });
});

// The whole point of #500: the row a person clicks must survive the live overlay AND lead
// somewhere. This walks the same path /practices does -- roll up, overlay the current
// suppressions, then follow the row's own evidence link.
describe("the demo's accepted practice rows lead somewhere", () => {
  const overlaid = new Map(
    DEMO_RUNS.map((run) => [
      agentRegionKey(run.agent_id, run.scope.aws_region),
      overlaySuppressions(
        run.findings.map((f) => ({ ...f, agentId: run.agent_id })),
        (f) => DEMO_SUPPRESSIONS[f.agentId] ?? [],
        DEMO_NOW.toISOString().slice(0, 10),
      ),
    ]),
  );
  const rows = applyLivePractices(rollupPractices(demoSources()), overlaid);
  const accepted = rows.filter((r) => r.status === "accepted");

  it("still reads accepted after the live overlay, never Gap", () => {
    expect(accepted.length).toBeGreaterThan(0);
  });

  it("returns findings for every accepted row's evidence link", () => {
    const all = DEMO_RUNS.flatMap((run) =>
      run.findings.map((f) => ({ ...f, agentId: run.agent_id })),
    );
    for (const row of accepted) {
      const evidence = findingsForPractice(all, row.id);
      expect({ practice: row.id, evidence: evidence.length > 0 }).toEqual({
        practice: row.id,
        evidence: true,
      });
    }
  });
});

describe("demo fixture resource types", () => {
  // schema.py documents Resource.type as "aws:service:resource" and every agent emits it. The
  // fixtures said "rds:db" and "ec2:volume" for 25 of 27 blocks, which is the same class of trap
  // spec section 15 records for humanizeSchedule: a fixture using a shape the real producer never
  // emits makes anything keyed on it work in demo and fail in production, or the reverse. The AWS
  // console links are keyed on exactly this string.
  const types = DEMO_RUNS.flatMap((r) => r.findings.map((f) => f.resource.type));

  it("has resource types to check", () => {
    expect(types.length).toBeGreaterThan(20);
  });

  it("uses the documented aws:service:resource shape everywhere", () => {
    const wrong = [...new Set(types.filter((t) => !/^aws:[a-z0-9-]+:[a-z0-9-]+$/.test(t)))];
    expect(wrong).toEqual([]);
  });
});
