// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { cadenceByAgent } from "./fleet-page";
import { humanizeSchedule, type AgentHealthRow } from "@/lib/fleet/health";

const row = (
  agentId: string,
  scheduleSummary: string,
  over: { paused?: boolean } = {},
): AgentHealthRow =>
  ({ agentId, scheduleSummary, paused: over.paused ?? false }) as AgentHealthRow;

// Fixtures come from the real producer, never from a hand-written guess at its output. The first
// version of this file used "Weekly" and "Daily", which `humanizeSchedule` never emits, so it
// could not see that the card rendered "Runs no schedule", "Runs weekly (mon)" and
// "Runs cron(0 6 ? * mon *)" for shapes that are live today.
const EVERY_SIX_HOURS = humanizeSchedule("rate(6 hours)");
const WEEKLY = humanizeSchedule("cron(0 13 ? * MON *)");
const DAILY = humanizeSchedule("cron(0 13 ? * * *)");
const MONTHLY = humanizeSchedule("cron(0 13 1 * ? *)");
const CUSTOM = humanizeSchedule("cron(0 6 ? * MON#2 *)");
const ABSENT = humanizeSchedule(undefined);

describe("humanizeSchedule's actual outputs", () => {
  /** Guards every fixture below. If the producer's wording changes, this fails here rather than
   *  letting the rest of the file keep asserting against a shape that no longer exists. */
  it("emits exactly the six shapes this file is written against", () => {
    expect([EVERY_SIX_HOURS, WEEKLY, DAILY, MONTHLY, CUSTOM, ABSENT]).toEqual([
      "every 6 hours",
      "weekly (Mon)",
      "daily",
      "monthly",
      "cron(0 6 ? * MON#2 *)",
      "no schedule",
    ]);
  });
});

describe("cadenceByAgent", () => {
  it("keys each agent's cadence by its id", () => {
    expect(cadenceByAgent([row("cost-watchdog", WEEKLY), row("iam-auditor", DAILY)])).toEqual({
      "cost-watchdog": "weekly (Mon)",
      "iam-auditor": "daily",
    });
  });

  /** The health load fails on a tenant whose control plane cannot be read. The grid must still
   *  render, so absent health is an empty map rather than a throw. */
  it("returns an empty map when health is unavailable", () => {
    expect(cadenceByAgent(null)).toEqual({});
  });

  it("returns an empty map for an account with no agents", () => {
    expect(cadenceByAgent([])).toEqual({});
  });

  /** An agent whose schedule could not be summarised must not render an empty cadence line. */
  it("omits an agent with no cadence summary", () => {
    expect(cadenceByAgent([row("drift-watcher", "")])).toEqual({});
  });

  /** "no schedule" is a truthy string, so it rendered as "Runs no schedule": a card claiming a
   *  cadence for an agent that has none. It is the one summary that is not a cadence at all. */
  it("omits an agent with no schedule at all", () => {
    expect(cadenceByAgent([row("drift-watcher", ABSENT)])).toEqual({});
  });

  /** `paused` means the agent HAS rules and every one of them is disabled, and `scheduleSummary`
   *  then describes one of those disabled rules. Rendering it promises a cadence the agent will
   *  not honour, and the card has one line with no room to qualify it, so it shows nothing. */
  it("omits a paused agent, whose summary describes a rule that will not fire", () => {
    expect(cadenceByAgent([row("cost-watchdog", WEEKLY, { paused: true })])).toEqual({});
  });

  it("keeps an agent whose schedule is live alongside a paused one", () => {
    expect(
      cadenceByAgent([
        row("cost-watchdog", WEEKLY, { paused: true }),
        row("iam-auditor", DAILY),
      ]),
    ).toEqual({ "iam-auditor": "daily" });
  });

  /** Verbatim, for every shape the producer can return. The Schedules table on the same page
   *  prints `scheduleSummary` as produced, so anything reshaped here makes the card above
   *  disagree with the table below: lowercasing turned "weekly (Mon)" into "weekly (mon)" and
   *  "cron(0 6 ? * MON#2 *)" into a mangled expression. */
  it("passes every real summary through unchanged", () => {
    expect(
      cadenceByAgent([
        row("a", EVERY_SIX_HOURS),
        row("b", WEEKLY),
        row("c", DAILY),
        row("d", MONTHLY),
        row("e", CUSTOM),
      ]),
    ).toEqual({
      a: "every 6 hours",
      b: "weekly (Mon)",
      c: "daily",
      d: "monthly",
      e: "cron(0 6 ? * MON#2 *)",
    });
  });
});
