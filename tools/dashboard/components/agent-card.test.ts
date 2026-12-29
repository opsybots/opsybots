// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { AgentCard } from "./agent-card";
import { buildAgentView } from "@/lib/pillars";
import type { AgentView } from "@/lib/pillars";
import type { AgentRun, CheckResult, SeverityCounts } from "@/lib/schema/findings";
import type { LambdaState } from "@/lib/aws/lambda";
import type { ScheduleRule } from "@/lib/aws/eventbridge";

// Mirrors the makeRun() helper in lib/pillars.test.ts (unexported there, so reproduced here
// rather than reached into a .test.ts file from another one).
function makeRun(
  over: {
    status?: AgentRun["run_status"];
    sev?: Partial<SeverityCounts>;
    startedAt?: string;
    checks?: CheckResult[];
    headline?: string;
  } = {},
): AgentRun {
  const sev: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, ...over.sev };
  return {
    schema_version: "1.0",
    agent_id: "iam-auditor",
    agent_version: "1.0.0",
    run_id: "01TEST",
    run_started_at: over.startedAt ?? "2026-08-12T06:00:00Z",
    run_completed_at: over.startedAt ?? "2026-08-12T06:01:00Z",
    run_status: over.status ?? "success",
    scope: { aws_account_id: "1", aws_region: "us-east-1", environment: "prod" },
    summary: {
      findings_count: sev.critical + sev.high + sev.medium + sev.low + sev.info,
      severity_counts: sev,
      headline: over.headline ?? "headline",
    },
    metrics: { tokens_input: 0, tokens_output: 0, model_cost_usd: 0, duration_seconds: 0 },
    findings: [],
    checks: over.checks,
  };
}

const LAMBDA: LambdaState = { exists: true, function_name: "x-iam-auditor" };
const NOW_MS = new Date("2026-08-12T12:00:00Z").getTime();

function render(view: AgentView, cadence?: string): string {
  return renderToStaticMarkup(createElement(AgentCard, { view, nowMs: NOW_MS, cadence }));
}

// Exact literal from clear-badge.tsx / severity-marks.tsx, chosen because both also appear
// (with a slash suffix, or via the unrelated Lambda-health ring) elsewhere on this card, so a
// bare "bg-status-healthy" substring check would false-positive on the technical strip.
const BADGE_LABEL = 'aria-label="Nothing outstanding"';
const TINT_BORDER = "border-status-healthy/40";
const TINT_BG = "bg-status-healthy/5";
// The clear branch of SeverityMarks. It used to be a solid green band and is now an empty
// spacer, so the marker is the attribute rather than a colour class.
const BAND = 'data-state="clear"';

// The server renders this card in UTC and the browser renders it again where the reader is. Fleet's
// ten cards each printed the scan's time in both zones, which React reports as error 418.
it("renders the same text whatever the time zone", () => {
  const view = buildAgentView({
    agent_id: "iam-auditor",
    region_runs: [makeRun({ startedAt: "2026-08-12T01:53:00Z" })],
    lambda: LAMBDA,
    schedules: [],
  });
  try {
    const [server, browser] = ["UTC", "America/Chicago"].map((tz) => {
      vi.stubEnv("TZ", tz);
      return render(view, "daily");
    });
    expect(browser).toBe(server);
    expect(server).toContain("Aug 12, 2026, 01:53 UTC");
  } finally {
    vi.unstubAllEnvs();
  }
});

describe("AgentCard healthy treatment", () => {
  it("does not badge, tint or band a failed run even though its severity counts are all zero", () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [makeRun({ status: "failure" })],
      lambda: LAMBDA,
      schedules: [],
    });
    // Sanity: this is exactly the shape the fix targets — a failed run with all-zero counts.
    expect(view.status).toBe("failed");
    expect(view.aggregate.severityCounts).toEqual({
      critical: 0, high: 0, medium: 0, low: 0, info: 0,
    });

    const html = render(view);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(TINT_BG);
    expect(html).not.toContain(BAND);
    expect(html).toContain("Scan failed");
  });

  it("does not badge, tint or band an agent that has never run", () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [],
      lambda: LAMBDA,
      schedules: [],
    });
    expect(view.status).toBe("none");

    const html = render(view);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(TINT_BG);
    expect(html).not.toContain(BAND);
    expect(html).toContain("No runs yet");
  });

  it("badges, tints and bands a genuinely healthy agent", () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [makeRun()],
      lambda: LAMBDA,
      schedules: [],
    });
    expect(view.status).toBe("healthy");

    const html = render(view);
    expect(html).toContain(BADGE_LABEL);
    expect(html).toContain(TINT_BORDER);
    expect(html).toContain(TINT_BG);
    expect(html).toContain(BAND);
  });

  /**
   * The marks tail line reads "2 informational" on an info-only agent, and the technical strip
   * right beneath it read "0 crit · 0 high · 0 med · 0 low", so the two contradicted each other on
   * the same card. The strip counts info too.
   */
  it("counts info findings in the technical strip, so it cannot contradict the marks tail line", () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [makeRun({ sev: { info: 2 } })],
      lambda: LAMBDA,
      schedules: [],
    });
    const html = render(view);
    expect(html).toContain("2 informational");
    expect(html).toContain("0 crit · 0 high · 0 med · 0 low · 2 info");
  });

  it("keeps the failed card's red border rather than a healthy green one, regardless of cn() clause order", () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [makeRun({ status: "failure" })],
      lambda: LAMBDA,
      schedules: [],
    });
    const html = render(view);
    expect(html).toContain("border-status-risk/50");
    expect(html).not.toContain(TINT_BORDER);
  });
});

/**
 * #788: the healthy treatment had no recency, so a clean run of any age, or the old findings of an
 * agent removed from the stack, painted like this morning's clean run. It now follows Fleet's
 * rule (lib/fleet/currency.ts) and says why when it withholds.
 */
describe("AgentCard currency", () => {
  const WEEKLY: ScheduleRule = {
    name: "x-iam-auditor-weekly",
    schedule_expression: "cron(0 13 ? * MON *)",
    state: "ENABLED",
  };
  const STALE = "2026-07-01T06:00:00Z"; // 42 days before NOW_MS

  function assertNoTreatment(html: string) {
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(TINT_BG);
    expect(html).not.toContain(BAND);
  }

  it("does not badge, tint or band a clean run past twice its schedule, and says how old it is", () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [makeRun({ startedAt: STALE })],
      lambda: LAMBDA,
      schedules: [WEEKLY],
    });
    expect(view.status).toBe("healthy");
    const html = render(view);
    assertNoTreatment(html);
    expect(html).toContain("Stale, last run 42d ago");
  });

  it("does not badge, tint or band an agent whose Lambda is gone", () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [makeRun()],
      lambda: { exists: false, function_name: "x-iam-auditor" },
      schedules: [WEEKLY],
    });
    const html = render(view);
    assertNoTreatment(html);
    expect(html).toContain("Not deployed");
  });

  it("does not badge, tint or band an agent whose schedule is paused", () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [makeRun()],
      lambda: LAMBDA,
      schedules: [{ ...WEEKLY, state: "DISABLED" }],
    });
    const html = render(view);
    assertNoTreatment(html);
    expect(html).toContain("Paused");
  });

  it("still badges a clean run inside twice its schedule", () => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [makeRun()],
      lambda: LAMBDA,
      schedules: [WEEKLY],
    });
    const html = render(view);
    expect(html).toContain(BADGE_LABEL);
    expect(html).toContain(BAND);
    expect(html).not.toContain("Stale");
  });
});

describe("AgentCard cadence line", () => {
  const view = () =>
    buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [makeRun()],
      lambda: LAMBDA,
      schedules: [],
    });

  /** `humanizeSchedule` produces "weekly (Mon)" and, for a shape it cannot classify, the raw cron
   *  expression. The card used to lowercase whatever it was handed, so it rendered
   *  "Runs weekly (mon)" and "Runs cron(0 6 ? * mon *)" while the Schedules table on the same page
   *  printed the same field with its real casing. */
  it("renders the cadence exactly as it was given, so it agrees with the Schedules table", () => {
    const html = render(view(), "weekly (Mon)");
    expect(html).toContain("Runs weekly (Mon)");
    expect(html).not.toContain("Runs weekly (mon)");
  });

  it("does not mangle a raw cron expression it cannot phrase any better", () => {
    expect(render(view(), "cron(0 6 ? * MON#2 *)")).toContain("Runs cron(0 6 ? * MON#2 *)");
  });

  it("renders no cadence line at all when there is no cadence to show", () => {
    expect(render(view())).not.toContain("Runs ");
  });
});

/** #903: a check that could not run is not a pass, so the clean look is withheld and the card says why. */
describe("AgentCard unverified checks", () => {
  const ERR: CheckResult[] = [{ name: "c", status: "error", findings_count: 0 }];
  const build = (startedAt?: string) =>
    buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [makeRun({ checks: ERR, startedAt })],
      lambda: LAMBDA,
      schedules: [{ name: "x-weekly", schedule_expression: "cron(0 13 ? * MON *)", state: "ENABLED" }],
    });

  it("does not badge, tint or band it, and says what happened", () => {
    const view = build();
    expect(view.status).toBe("healthy");
    const html = render(view);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(TINT_BG);
    expect(html).not.toContain(BAND);
    expect(html).toContain("Couldn&#x27;t check everything");
  });

  it("shows the stale note first when the agent is also stale", () => {
    const html = render(build("2026-07-01T06:00:00Z"));
    expect(html).toContain("Stale, last run 42d ago");
    expect(html).not.toContain("check everything");
  });
});

/** A medium finding is open work. The card was green with a tick over it, and its count hidden. */
describe("AgentCard with open findings and nothing critical or high", () => {
  const card = (sev: Partial<SeverityCounts>) => {
    const view = buildAgentView({
      agent_id: "iam-auditor",
      region_runs: [makeRun({ sev })],
      lambda: LAMBDA,
      schedules: [],
    });
    expect(view.status).toBe("healthy");
    return render(view);
  };

  it.each([{ medium: 1 }, { low: 1 }])("shows the count, not the tick, for %o", (sev) => {
    const html = card(sev);
    expect(html).not.toContain(BADGE_LABEL);
    expect(html).not.toContain(TINT_BORDER);
    expect(html).not.toContain(TINT_BG);
    expect(html).toContain('1 <span class="text-xs font-medium text-fg-faint">finding</span>');
  });

  it("keeps the tick for an informational finding, which is not a gap", () => {
    expect(card({ info: 1 })).toContain(BADGE_LABEL);
  });
});

describe("AgentCard says each thing once", () => {
  const html = (headline: string, cadence?: string, startedAt?: string) =>
    render(
      buildAgentView({
        agent_id: "iam-auditor",
        region_runs: [makeRun({ headline, startedAt, sev: { high: 2 } })],
        lambda: LAMBDA,
        schedules: [{ name: "x-weekly", schedule_expression: "cron(0 13 ? * MON *)", state: "ENABLED" }],
      }),
      cadence,
    );

  it("does not repeat the count the agent's own headline opens with", () => {
    const out = html("2 IAM findings (2 high) — 2 actionable. Rotate the old keys.");
    expect(out).not.toContain("2 IAM findings");
    // The rest of it is still there in the technical view, on a line of its own.
    expect(out).toMatch(/<p class="[^"]*technical-only[^"]*"><span class="technical-only">2 actionable\. Rotate/);
  });

  it("keeps what the headline adds to the count", () => {
    expect(html("Sunset posture: 2 end-of-support findings in us-east-1 (2 high); 1 forced within 90 days")).toContain(
      ">1 forced within 90 days<",
    );
  });

  it("puts the last run and the schedule on one line", () => {
    expect(html("headline", "weekly (Mon)")).toContain("Last run 6h ago · Runs weekly (Mon)");
  });

  it("gives a stale run's age once", () => {
    const out = html("headline", "weekly (Mon)", "2026-07-01T06:00:00Z");
    expect(out.match(/42d ago/g)).toHaveLength(1);
    expect(out).toContain("Runs weekly (Mon)");
  });
});
