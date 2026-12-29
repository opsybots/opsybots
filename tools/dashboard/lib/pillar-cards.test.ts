// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildPillarCards, OVERVIEW_PILLAR_ORDER } from "./pillar-cards";
import type { AgentView, AgentStatus, PillarRollup, PillarId } from "./pillars";
import { openCount, PILLARS, STATUS_LABEL } from "./pillars";
import type { CheckResult, SeverityCounts } from "./schema/findings";
import type { ScheduleRule } from "./aws/eventbridge";

const NOW = new Date("2026-08-12T12:00:00Z");
const WEEKLY: ScheduleRule = {
  name: "x-weekly",
  schedule_expression: "cron(0 13 ? * MON *)",
  state: "ENABLED",
};

function makeView(
  over: {
    agentId?: string;
    displayName?: string;
    status?: AgentStatus;
    sev?: Partial<SeverityCounts>;
    identifiedUsd?: number | null;
    regions?: string[];
    lastRunAt?: string | null;
    runCount?: number;
    deployed?: boolean;
    schedules?: ScheduleRule[];
    checks?: CheckResult[] | null;
  } = {},
): AgentView {
  const sev: SeverityCounts = {
    critical: 0, high: 0, medium: 0, low: 0, info: 0, ...over.sev,
  };
  const findingsCount = openCount(sev);
  const status = over.status ?? "healthy";
  return {
    agentId: over.agentId ?? "iam-auditor",
    displayName: over.displayName ?? "IAM Auditor",
    status,
    regionRuns: Array.from({ length: over.runCount ?? 1 }, () => ({ checks: over.checks })),
    aggregate: {
      regions: over.regions ?? ["us-east-1"],
      severityCounts: sev,
      findingsCount,
      identifiedUsd: over.identifiedUsd ?? null,
      actionableCount: null,
      lastRunAt: over.lastRunAt === undefined ? "2026-08-12T06:00:00Z" : over.lastRunAt,
      status,
    },
    lambda: { exists: over.deployed ?? true, function_name: "x" },
    schedules: over.schedules ?? [WEEKLY],
  } as unknown as AgentView;
}

function rollup(
  id: PillarId,
  kind: "issues" | "cost",
  agents: AgentView[],
  status: AgentStatus = "healthy",
): PillarRollup {
  return {
    id,
    label: id[0]!.toUpperCase() + id.slice(1),
    kind,
    comingSoon: agents.length === 0,
    status,
    metric: "",
    agents,
  };
}

describe("buildPillarCards ordering", () => {
  it("emits cards in OVERVIEW_PILLAR_ORDER regardless of input order", () => {
    const rollups: PillarRollup[] = [
      rollup("performance", "issues", []),
      rollup("cost", "cost", []),
      rollup("security", "issues", []),
      rollup("availability", "issues", []),
      rollup("operations", "issues", []),
    ];
    expect(buildPillarCards(rollups, NOW).map((c) => c.id)).toEqual(OVERVIEW_PILLAR_ORDER);
  });

  it("puts security first and operations second, ahead of cost", () => {
    expect(OVERVIEW_PILLAR_ORDER.slice(0, 3)).toEqual(["security", "operations", "cost"]);
  });

  it("covers every registered pillar, so a new PILLARS entry cannot silently vanish", () => {
    expect([...OVERVIEW_PILLAR_ORDER].sort()).toEqual(PILLARS.map((p) => p.id).sort());
  });
});

describe("buildPillarCards hero metric", () => {
  it("sums identified $/mo across a cost pillar", () => {
    const cards = buildPillarCards(
      [rollup("cost", "cost", [
        makeView({ agentId: "cost-watchdog", identifiedUsd: 612, sev: { high: 1, medium: 1 } }),
        makeView({ agentId: "commitment-scanner", identifiedUsd: 1240, sev: { high: 1, medium: 2 } }),
      ])],
      NOW,
    );
    expect(cards[0]!.hero).toEqual({ value: "$1,852/mo", label: "identified" });
    expect(cards[0]!.heroTone).toBe("cost");
  });

  it("prefers criticals for an issues pillar", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [makeView({ sev: { critical: 2, high: 5 } })], "risk")],
      NOW,
    );
    expect(cards[0]!.hero).toEqual({ value: "2", label: "critical" });
    expect(cards[0]!.heroTone).toBe("risk");
  });

  it("falls back to highs when there are no criticals", () => {
    const cards = buildPillarCards(
      [rollup("availability", "issues", [makeView({ sev: { high: 2, medium: 1 } })], "attention")],
      NOW,
    );
    expect(cards[0]!.hero).toEqual({ value: "2", label: "high" });
    expect(cards[0]!.heroTone).toBe("attention");
  });

  it("falls back to a findings count when nothing is critical or high", () => {
    const cards = buildPillarCards(
      [rollup("operations", "issues", [makeView({ sev: { medium: 1, low: 2, info: 3 } })])],
      NOW,
    );
    expect(cards[0]!.hero).toEqual({ value: "3", label: "findings" });
    expect(cards[0]!.heroTone).toBe("neutral");
    const one = buildPillarCards([rollup("operations", "issues", [makeView({ sev: { low: 1, info: 3 } })])], NOW);
    expect(one[0]!.hero).toEqual({ value: "1", label: "finding" });
  });

  it("says Healthy when a genuinely healthy pillar has no findings at all", () => {
    const cards = buildPillarCards([rollup("performance", "issues", [makeView()])], NOW);
    expect(cards[0]!.hero).toEqual({ value: "Healthy", label: "" });
  });

  /** A failed run reports zero findings but is not healthy: the hero text must not say so,
   *  since PillarCard's badge (gated on status === "healthy") does not replace it here either. */
  it("says Scan failed, not Healthy, when a failed pillar has no findings at all", () => {
    const cards = buildPillarCards(
      [rollup("performance", "issues", [makeView({ status: "failed" })], "failed")],
      NOW,
    );
    expect(cards[0]!.hero).toEqual({ value: "Scan failed", label: "" });
  });

  it("says No runs, not Healthy, when a never-run pillar has no findings at all", () => {
    const cards = buildPillarCards(
      [
        rollup(
          "performance",
          "issues",
          [makeView({ status: "none", runCount: 0, lastRunAt: null })],
          "none",
        ),
      ],
      NOW,
    );
    expect(cards[0]!.hero).toEqual({ value: "No runs", label: "" });
  });

  /**
   * The three zero-findings hero strings used to be literals in pillar-cards.ts, mirroring an
   * unexported LABEL map in components/status-indicator.tsx. This asserts they are the SAME
   * strings the StatusPill shows, so the mirror cannot come back by accident.
   */
  it("takes its zero-findings wording from the shared status label map", () => {
    const healthy = buildPillarCards([rollup("performance", "issues", [makeView()])], NOW);
    expect(healthy[0]!.hero.value).toBe(STATUS_LABEL.healthy);

    const failed = buildPillarCards(
      [rollup("performance", "issues", [makeView({ status: "failed" })], "failed")],
      NOW,
    );
    expect(failed[0]!.hero.value).toBe(STATUS_LABEL.failed);

    const none = buildPillarCards(
      [rollup("performance", "issues", [makeView({ status: "none", runCount: 0 })], "none")],
      NOW,
    );
    expect(none[0]!.hero.value).toBe(STATUS_LABEL.none);
  });

  it("falls back to the severity chain for a cost pillar when no agent reports an identified figure", () => {
    const cards = buildPillarCards(
      [rollup("cost", "cost", [
        makeView({ agentId: "commitment-scanner", identifiedUsd: null, sev: { high: 2 } }),
      ])],
      NOW,
    );
    expect(cards[0]!.hero).toEqual({ value: "2", label: "high" });
    expect(cards[0]!.heroTone).toBe("attention");
  });
});

/**
 * The roll-up half of the healthy-treatment rule. `worstStatus` ranks "healthy" above "none", so
 * a pillar holding one clean agent and one that has never run rolls up "healthy" (and must keep
 * doing so: the ranking is shared with the StatusDot, pillarChips and overallPosture). This flag
 * is what lets the card withhold the treatment without touching the status.
 */
describe("buildPillarCards allAgentsRan", () => {
  it("is true when every agent in the pillar has a run to report", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [makeView(), makeView({ agentId: "threat-scanner" })])],
      NOW,
    );
    expect(cards[0]!.allAgentsRan).toBe(true);
  });

  it("is false when one agent has never run, even though the pillar rolls up healthy", () => {
    const cards = buildPillarCards(
      [
        rollup(
          "security",
          "issues",
          [
            makeView({ agentId: "iam-auditor", status: "healthy" }),
            makeView({ agentId: "security-scanner", status: "none", runCount: 0, lastRunAt: null }),
          ],
          "healthy",
        ),
      ],
      NOW,
    );
    expect(cards[0]!.status).toBe("healthy");
    expect(cards[0]!.allAgentsRan).toBe(false);
  });

  /** The badge is withheld on this card, so the hero text is what the reader actually gets. */
  it("does not put Healthy in the hero of a pillar that has not been scanned end to end", () => {
    const cards = buildPillarCards(
      [
        rollup(
          "security",
          "issues",
          [
            makeView({ agentId: "iam-auditor", status: "healthy" }),
            makeView({ agentId: "security-scanner", status: "none", runCount: 0, lastRunAt: null }),
          ],
          "healthy",
        ),
      ],
      NOW,
    );
    expect(cards[0]!.hero.value).not.toBe(STATUS_LABEL.healthy);
    expect(cards[0]!.hero).toEqual({ value: "No findings", label: "" });
  });

  /** Vacuously true, and harmless: an undeployed pillar's status is "none", never "healthy". */
  it("is vacuously true for an undeployed pillar, which no treatment reads", () => {
    const cards = buildPillarCards([rollup("performance", "issues", [], "none")], NOW);
    expect(cards[0]!.deployed).toBe(false);
    expect(cards[0]!.status).toBe("none");
    expect(cards[0]!.allAgentsRan).toBe(true);
  });
});

/**
 * #788: a clean run of any age used to paint the card healthy, and so did an agent removed from
 * the stack, whose findings stay in S3. The card now withholds the treatment by Fleet's rule
 * (lib/fleet/currency.ts); the status itself is left alone, the same way allAgentsRan works.
 */
describe("buildPillarCards allAgentsCurrent", () => {
  const STALE = "2026-07-01T06:00:00Z"; // 42 days before NOW, past twice a weekly schedule

  it("is true when every agent's newest run is inside twice its schedule", () => {
    const cards = buildPillarCards([rollup("security", "issues", [makeView()])], NOW);
    expect(cards[0]!.allAgentsCurrent).toBe(true);
    expect(cards[0]!.hero).toEqual({ value: STATUS_LABEL.healthy, label: "" });
  });

  it("is false for a clean run past twice its schedule, while the status stays healthy", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [makeView({ lastRunAt: STALE })])],
      NOW,
    );
    expect(cards[0]!.status).toBe("healthy");
    expect(cards[0]!.allAgentsCurrent).toBe(false);
  });

  it("is false when one agent of the pillar was removed from the stack", () => {
    const cards = buildPillarCards(
      [
        rollup("security", "issues", [
          makeView({ agentId: "iam-auditor" }),
          makeView({ agentId: "security-scanner", deployed: false }),
        ]),
      ],
      NOW,
    );
    expect(cards[0]!.allAgentsCurrent).toBe(false);
  });

  it("does not put Healthy in the hero of a pillar whose clean run is stale", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [makeView({ lastRunAt: STALE })])],
      NOW,
    );
    expect(cards[0]!.hero).toEqual({ value: "No findings", label: "" });
  });

  it("notes why an agent is not current on its row", () => {
    const cards = buildPillarCards(
      [
        rollup("security", "issues", [
          makeView({ agentId: "iam-auditor", lastRunAt: STALE }),
          makeView({ agentId: "security-scanner", deployed: false }),
          makeView({ agentId: "threat-scanner", schedules: [{ ...WEEKLY, state: "DISABLED" }] }),
        ]),
      ],
      NOW,
    );
    expect(cards[0]!.agents.map((a) => a.note)).toEqual([
      "Stale, last run 42d ago",
      "Not deployed",
      "Paused",
    ]);
  });

  it("keeps Scan failed ahead of the currency note, since a failed run is the louder fact", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [makeView({ status: "failed", lastRunAt: STALE })], "failed")],
      NOW,
    );
    expect(cards[0]!.agents[0]!.note).toBe("Scan failed");
  });
});

describe("buildPillarCards agent rows", () => {
  it("caps at two chips and rolls the rest into an N more chip counting findings", () => {
    const cards = buildPillarCards(
      [rollup("operations", "issues", [
        makeView({
          agentId: "sunset-scanner",
          displayName: "Sunset Scanner",
          sev: { critical: 1, high: 1, medium: 1, low: 1 },
        }),
      ])],
      NOW,
    );
    expect(cards[0]!.agents[0]!.chips).toEqual([
      { label: "1 crit", tone: "risk" },
      { label: "1 high", tone: "attention" },
      { label: "2 more", tone: "muted" },
    ]);
  });

  it("counts remaining findings, not remaining hidden severity classes, in the overflow chip", () => {
    const cards = buildPillarCards(
      [rollup("operations", "issues", [
        makeView({
          agentId: "sunset-scanner",
          displayName: "Sunset Scanner",
          sev: { high: 1, medium: 5, low: 3 },
        }),
      ])],
      NOW,
    );
    expect(cards[0]!.agents[0]!.chips).toEqual([
      { label: "1 high", tone: "attention" },
      { label: "5 med", tone: "muted" },
      { label: "3 more", tone: "muted" },
    ]);
  });

  it("leaves informational findings out of the chips and the overflow", () => {
    const chips = (sev: Partial<SeverityCounts>) =>
      buildPillarCards([rollup("security", "issues", [makeView({ sev })])], NOW)[0]!.agents[0]!.chips;
    expect(chips({ info: 4 })).toEqual([]);
    expect(chips({ critical: 1, high: 1, low: 1, info: 4 }).at(-1)).toEqual({ label: "1 more", tone: "muted" });
  });

  it("omits the overflow chip when two chips cover everything", () => {
    const cards = buildPillarCards(
      [rollup("availability", "issues", [makeView({ sev: { high: 2, medium: 1 } })])],
      NOW,
    );
    expect(cards[0]!.agents[0]!.chips).toEqual([
      { label: "2 high", tone: "attention" },
      { label: "1 med", tone: "muted" },
    ]);
  });

  it("leads a cost agent with its $/mo chip", () => {
    const cards = buildPillarCards(
      [rollup("cost", "cost", [
        makeView({ agentId: "cost-watchdog", identifiedUsd: 612, sev: { high: 1, medium: 1 } }),
      ])],
      NOW,
    );
    expect(cards[0]!.agents[0]!.chips).toEqual([
      { label: "$612/mo", tone: "cost" },
      { label: "1 high", tone: "attention" },
      { label: "1 more", tone: "muted" },
    ]);
  });

  it("links each row to that agent's page", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [makeView({ agentId: "threat-scanner" })])],
      NOW,
    );
    expect(cards[0]!.agents[0]!.href).toBe("/agents/threat-scanner");
  });

  it("notes an agent with no runs instead of showing empty chips", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [makeView({ status: "none", runCount: 0, lastRunAt: null })])],
      NOW,
    );
    expect(cards[0]!.agents[0]!.note).toBe("No runs yet");
    expect(cards[0]!.agents[0]!.chips).toEqual([]);
  });

  it("notes a failed scan with no findings and shows no chips", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [makeView({ status: "failed", sev: {} })], "failed")],
      NOW,
    );
    expect(cards[0]!.agents[0]!.note).toBe("Scan failed");
    expect(cards[0]!.agents[0]!.chips).toEqual([]);
  });

  it("keeps the Scan failed note alongside the agent's severity chips when it has countable findings", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [makeView({ status: "failed", sev: { high: 5 } })], "failed")],
      NOW,
    );
    expect(cards[0]!.agents[0]!.note).toBe("Scan failed");
    expect(cards[0]!.agents[0]!.chips).toEqual([{ label: "5 high", tone: "attention" }]);
  });
});

describe("buildPillarCards meta", () => {
  it("counts distinct regions across the pillar rather than summing per agent", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [
        makeView({ agentId: "iam-auditor", regions: ["us-east-1"] }),
        makeView({ agentId: "security-scanner", regions: ["us-east-1", "sa-east-1"] }),
      ])],
      NOW,
    );
    expect(cards[0]!.regionCount).toBe(2);
    expect(cards[0]!.agentCount).toBe(2);
  });

  it("reports the most recent run across the pillar", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [
        makeView({ agentId: "iam-auditor", lastRunAt: "2026-08-10T12:00:00Z" }),
        makeView({ agentId: "threat-scanner", lastRunAt: "2026-08-12T06:00:00Z" }),
      ])],
      NOW,
    );
    expect(cards[0]!.lastRunRelative).toBe("6h ago");
  });

  it("marks a pillar with no agents as not deployed", () => {
    const cards = buildPillarCards([rollup("performance", "issues", [])], NOW);
    expect(cards[0]!.deployed).toBe(false);
    expect(cards[0]!.hero).toEqual({ value: "No runs", label: "" });
    expect(cards[0]!.agents).toEqual([]);
    expect(cards[0]!.lastRunRelative).toBeNull();
  });

  /** The pillar cards are the Overview's drill-in, so the filter has to survive the click.
   *  `/agents` is now a `redirect("/fleet")`, and a Next redirect drops the query string, so
   *  pointing these at `/agents?pillar=..` landed the reader on an unfiltered Fleet page showing
   *  all ten agents. The card must name the live route directly. */
  it("links the card title to the fleet view filtered to that pillar", () => {
    const cards = buildPillarCards([rollup("security", "issues", [makeView()])], NOW);
    expect(cards[0]!.href).toBe("/fleet?pillar=security");
  });

  it("never points a pillar card at a retired index route, which would drop the filter", () => {
    const cards = buildPillarCards(
      OVERVIEW_PILLAR_ORDER.map((id) => rollup(id, "issues", [makeView()])),
      NOW,
    );
    expect(cards).not.toHaveLength(0);
    for (const c of cards) {
      expect(c.href).toBe(`/fleet?pillar=${c.id}`);
    }
  });
});

/** #903: a check refused a read, or crashed, has not verified anything, so the card says so. */
describe("buildPillarCards allAgentsVerified", () => {
  const chk = (status: CheckResult["status"]): CheckResult => ({ name: "c", status, findings_count: 0 });

  it("is false and says so when a check could not run, while the status stays healthy", () => {
    const cards = buildPillarCards(
      [rollup("security", "issues", [makeView({ checks: [chk("pass"), chk("error")] })])],
      NOW,
    );
    expect(cards[0]!.status).toBe("healthy");
    expect(cards[0]!.allAgentsVerified).toBe(false);
    expect(cards[0]!.hero).toEqual({ value: "No findings", label: "" });
    expect(cards[0]!.agents[0]!.note).toBe("Couldn't check everything");
  });

  it("is true for passing checks, for runs that predate checks, and for an LLM-fallback partial run", () => {
    for (const checks of [[chk("pass"), chk("fail"), chk("accepted")], null, undefined]) {
      const cards = buildPillarCards([rollup("security", "issues", [makeView({ checks })])], NOW);
      expect(cards[0]!.allAgentsVerified).toBe(true);
      expect(cards[0]!.agents[0]!.note).toBeNull();
      expect(cards[0]!.hero).toEqual({ value: STATUS_LABEL.healthy, label: "" });
    }
  });

  it("ranks the note after Scan failed, No runs yet and the currency notes", () => {
    const unverified = [chk("error")];
    const stale = buildPillarCards(
      [rollup("security", "issues", [makeView({ checks: unverified, lastRunAt: "2026-07-01T06:00:00Z" })])],
      NOW,
    );
    expect(stale[0]!.agents[0]!.note).toBe("Stale, last run 42d ago");
    const failed = buildPillarCards(
      [rollup("security", "issues", [makeView({ checks: unverified, status: "failed" })], "failed")],
      NOW,
    );
    expect(failed[0]!.agents[0]!.note).toBe("Scan failed");
    const never = buildPillarCards(
      [rollup("security", "issues", [makeView({ status: "none", runCount: 0 })], "none")],
      NOW,
    );
    expect(never[0]!.agents[0]!.note).toBe("No runs yet");
  });
});
