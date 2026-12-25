// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { canRunNow, cadenceLabel } from "./agent-landing";

describe("canRunNow", () => {
  it("true only for editor/admin on a real account with the manager role", () => {
    expect(canRunNow("111122223333", "editor", true)).toBe(true);
    expect(canRunNow("111122223333", "admin", true)).toBe(true);
  });
  it("false for viewers", () => {
    expect(canRunNow("111122223333", "viewer", true)).toBe(false);
  });
  it("false with no selected account (empty)", () => {
    expect(canRunNow(null, "admin", true)).toBe(false);
  });
  it("false when the manager role is unavailable", () => {
    expect(canRunNow("111122223333", "editor", false)).toBe(false);
  });
});

describe("cadenceLabel", () => {
  it("maps a preset cron to its preset word", () => {
    expect(cadenceLabel([{ schedule_expression: "cron(0 13 ? * MON *)" }])).toBe("weekly");
    expect(cadenceLabel([{ schedule_expression: "cron(0 13 ? * * *)" }])).toBe("daily");
  });
  it("joins multiple schedules", () => {
    expect(
      cadenceLabel([
        { schedule_expression: "cron(0 13 ? * * *)" },
        { schedule_expression: "cron(0 13 ? * MON *)" },
      ]),
    ).toBe("daily · weekly");
  });
  it("recognizes an off-hour weekly cron by shape (not just the 13:00 preset)", () => {
    expect(cadenceLabel([{ schedule_expression: "cron(30 6 ? * TUE *)" }])).toBe("weekly");
  });
  it("falls back to a friendly string for a genuinely custom expression", () => {
    // rate(...) is not a daily/weekly/monthly shape, so it takes the cronToFriendly path.
    const out = cadenceLabel([{ schedule_expression: "rate(2 hours)" }]);
    expect(out.length).toBeGreaterThan(0);
    expect(out).not.toBe("custom");
  });
  it("returns an em-dash-free placeholder when there are no schedules", () => {
    expect(cadenceLabel([])).toBe("no schedule");
  });
  it("says a repeated cadence once, however many regions carry it", () => {
    const weekly = { schedule_expression: "cron(0 13 ? * MON *)" };
    expect(cadenceLabel([weekly, weekly, weekly])).toBe(cadenceLabel([weekly]));
  });
  it("still shows genuinely different cadences", () => {
    const label = cadenceLabel([
      { schedule_expression: "cron(0 13 ? * MON *)" },
      { schedule_expression: "cron(0 13 * * ? *)" },
    ]);
    expect(label.split(" · ")).toHaveLength(2);
  });
});
