// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PillarCard } from "./pillar-card";
import { buildPillarCards } from "@/lib/pillar-cards";
import { openCount } from "@/lib/pillars";
import type { AgentView, AgentStatus, PillarRollup, PillarId } from "@/lib/pillars";
import type { CheckResult, SeverityCounts } from "@/lib/schema/findings";

const NOW = new Date("2026-08-12T12:00:00Z");

// Mirrors makeView()/rollup() in lib/pillar-cards.test.ts (unexported there, so reproduced here
// rather than reached into a .test.ts file from another one).
function makeView(
  over: {
    agentId?: string;
    status?: AgentStatus;
    sev?: Partial<SeverityCounts>;
    runCount?: number;
    identifiedUsd?: number | null;
    lastRunAt?: string;
    deployed?: boolean;
    checks?: CheckResult[];
  } = {},
): AgentView {
  const sev: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, ...over.sev };
  const findingsCount = openCount(sev);
  const status = over.status ?? "healthy";
  return {
    agentId: over.agentId ?? "iam-auditor",
    displayName: "IAM Auditor",
    status,
    regionRuns: Array.from({ length: over.runCount ?? 1 }, () => ({ checks: over.checks })),
    aggregate: {
      regions: ["us-east-1"],
      severityCounts: sev,
      findingsCount,
      identifiedUsd: over.identifiedUsd ?? null,
      actionableCount: null,
      lastRunAt: over.lastRunAt ?? "2026-08-12T06:00:00Z",
      status,
    },
    lambda: { exists: over.deployed ?? true, function_name: "x" },
    schedules: [{ name: "x-weekly", schedule_expression: "cron(0 13 ? * MON *)", state: "ENABLED" }],
  } as unknown as AgentView;
}

function rollup(
  id: PillarId,
  agents: AgentView[],
  status: AgentStatus,
  kind: "issues" | "cost" = "issues",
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

function render(rollups: PillarRollup[]): string {
  const card = buildPillarCards(rollups, NOW)[0]!;
  return renderToStaticMarkup(createElement(PillarCard, { card }));
}

// See components/agent-card.test.ts for why these need the slash/no-slash distinction: the
// StatusDot and the technical strip elsewhere on the page also use suffixed status-healthy
// classes, and the un-suffixed band literal is the one unique to a genuinely clear card.
const BADGE_LABEL = 'aria-label="Nothing outstanding"';
const TINT_BORDER = "border-status-healthy/40";
const TINT_BG = "bg-status-healthy/5";
// The clear branch of SeverityMarks. It used to be a solid green band and is now an empty
// spacer, so the marker is the attribute rather than a colour class.
const BAND = 'data-state="clear"';

describe("PillarCard healthy treatment", () => {
  it("does not badge or tint a failed pillar even though its severity counts are all zero", () => {
    const rollups = [rollup("security", [makeView({ status: "failed", sev: {} })], "failed")];
    const cards = buildPillarCards(rollups, NOW);
    // Sanity: this is exactly the shape the fix targets — a failed run with all-zero counts.
    expect(cards[0]!.status).toBe("failed");
    expect(cards[0]!.severityCounts).toEqual({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });

    const html = render(rollups);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(TINT_BG);
    expect(html).not.toContain(BAND);
  });

  it("does not badge or tint a pillar whose agents have never run", () => {
    const rollups = [
      rollup("security", [makeView({ status: "none", runCount: 0, sev: {} })], "none"),
    ];
    expect(buildPillarCards(rollups, NOW)[0]!.status).toBe("none");

    const html = render(rollups);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(TINT_BG);
    expect(html).not.toContain(BAND);
  });

  /**
   * A live shape, not a contrivance: two agents in one pillar on different cadences, or a fleet
   * upgrade that adds an agent, both produce it inside the first scan cycle. `worstStatus` ranks
   * "healthy" above "none", so the pillar rolls up healthy while a row on the same card still
   * reads "No runs yet". The treatment is withheld; the status deliberately is not.
   */
  it("does not badge, tint or band a pillar whose agents have not all run", () => {
    const rollups = [
      rollup(
        "security",
        [
          makeView({ agentId: "iam-auditor", status: "healthy", sev: {} }),
          makeView({ agentId: "security-scanner", status: "none", runCount: 0, sev: {} }),
        ],
        "healthy",
      ),
    ];
    const card = buildPillarCards(rollups, NOW)[0]!;
    // Sanity: the rolled-up status is left alone, because worstStatus is shared with the
    // StatusDot, pillarChips and overallPosture. Only the treatment is withheld.
    expect(card.status).toBe("healthy");
    expect(card.allAgentsRan).toBe(false);

    const html = render(rollups);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(TINT_BG);
    expect(html).not.toContain(BAND);
    expect(html).toContain("No runs yet");
  });

  /**
   * #788: a weekly agent's clean run from six weeks ago, and an agent removed from the stack, both
   * painted exactly like this morning's clean run. Fleet already called both "needs attention".
   */
  it("does not badge, tint or band a pillar whose clean run is past twice its schedule", () => {
    const rollups = [
      rollup("security", [makeView({ status: "healthy", sev: {}, lastRunAt: "2026-07-01T06:00:00Z" })], "healthy"),
    ];
    const card = buildPillarCards(rollups, NOW)[0]!;
    expect(card.status).toBe("healthy");
    expect(card.allAgentsCurrent).toBe(false);

    const html = render(rollups);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(TINT_BG);
    expect(html).not.toContain(BAND);
    expect(html).toContain("Stale, last run 42d ago");
  });

  it("does not badge, tint or band a pillar holding an agent that is no longer deployed", () => {
    const rollups = [
      rollup("security", [makeView({ status: "healthy", sev: {}, deployed: false })], "healthy"),
    ];
    const html = render(rollups);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(BAND);
    expect(html).toContain("Not deployed");
  });

  it("does not badge, tint or band a pillar holding a check that could not run", () => {
    const rollups = [
      rollup(
        "security",
        [makeView({ status: "healthy", sev: {}, checks: [{ name: "c", status: "error", findings_count: 0 }] })],
        "healthy",
      ),
    ];
    const card = buildPillarCards(rollups, NOW)[0]!;
    expect(card.status).toBe("healthy");
    expect(card.allAgentsVerified).toBe(false);

    const html = render(rollups);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(TINT_BG);
    expect(html).not.toContain(BAND);
    expect(html).toContain("Couldn&#x27;t check everything");
  });

  it("badges and tints a genuinely healthy pillar", () => {
    const rollups = [rollup("security", [makeView({ status: "healthy", sev: {} })], "healthy")];
    expect(buildPillarCards(rollups, NOW)[0]!.status).toBe("healthy");
    expect(buildPillarCards(rollups, NOW)[0]!.allAgentsRan).toBe(true);

    const html = render(rollups);
    expect(html).toContain(BADGE_LABEL);
    expect(html).toContain(TINT_BORDER);
    expect(html).toContain(TINT_BG);
  });

  // "Healthy" means nothing critical or high, so these stood under a tick with their count hidden.
  it.each([{ medium: 1 }, { low: 1 }])("shows the count, not the tick, while %o is open", (sev) => {
    const rollups = [rollup("security", [makeView({ status: "healthy", sev })], "healthy")];
    expect(buildPillarCards(rollups, NOW)[0]!.status).toBe("healthy");

    const html = render(rollups);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(TINT_BG);
    expect(html).not.toContain(BAND);
    expect(html).toContain("1 medium or low");
  });

  it("keeps the tick over an informational finding, which is not a gap", () => {
    const html = render([rollup("security", [makeView({ status: "healthy", sev: { info: 2 } })], "healthy")]);
    expect(html).toContain(BADGE_LABEL);
    expect(html).toContain(TINT_BORDER);
  });

  it("still exempts the Cost hero from the badge on a genuinely healthy Cost pillar", () => {
    const rollups = [
      rollup(
        "cost",
        [makeView({ agentId: "cost-watchdog", status: "healthy", sev: {}, identifiedUsd: 612 })],
        "healthy",
        "cost",
      ),
    ];
    const cards = buildPillarCards(rollups, NOW);
    expect(cards[0]!.status).toBe("healthy");
    expect(cards[0]!.heroTone).toBe("cost");
    expect(cards[0]!.hero.value).toBe("$612/mo");

    const html = render(rollups);
    // Tint still applies (it is not exempt), but the badge must not replace the $/mo hero value.
    expect(html).toContain(TINT_BORDER);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).toContain("$612/mo");
  });

  // The agent list comes from the findings bucket, so an agent turned on a minute ago is not in it.
  it("says a pillar with no agent runs has none, not that its agent is not deployed", () => {
    const html = render([rollup("availability", [], "none")]);
    expect(html).toContain("No runs");
    expect(html).toContain("No agent for this pillar has run in this account. An admin can turn one on.");
    expect(html).not.toMatch(/deployed/i);
  });
});
