// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  PRESETS,
  cronForPreset,
  cadenceForExpression,
  retuneCron,
  isManagedRuleName,
  type SchedulePreset,
} from "./schedule";

describe("cronForPreset", () => {
  it("maps each preset to the 13:00 UTC cron used by the shipped defaults", () => {
    expect(cronForPreset("daily")).toBe("cron(0 13 ? * * *)");
    expect(cronForPreset("weekly")).toBe("cron(0 13 ? * MON *)");
    expect(cronForPreset("monthly")).toBe("cron(0 13 1 * ? *)");
  });
});

describe("isManagedRuleName", () => {
  it("accepts a rule that starts with the account prefix", () => {
    expect(isManagedRuleName("opsybots-cost-watchdog-weekly", "opsybots")).toBe(true);
  });
  it("rejects a foreign-prefixed or bare name (write allow-list guard)", () => {
    expect(isManagedRuleName("other-cost-watchdog-weekly", "opsybots")).toBe(false);
    expect(isManagedRuleName("opsybots", "opsybots")).toBe(false); // needs the trailing dash
    expect(isManagedRuleName("", "opsybots")).toBe(false);
  });
});

describe("cadenceForExpression", () => {
  it("classifies the shipped 13:00 defaults", () => {
    expect(cadenceForExpression("cron(0 13 ? * * *)")).toBe("daily");
    expect(cadenceForExpression("cron(0 13 ? * MON *)")).toBe("weekly");
    expect(cadenceForExpression("cron(0 13 1 * ? *)")).toBe("monthly");
  });
  it("recognizes cadence by SHAPE regardless of time-of-day (the staggered-schedule bug)", () => {
    expect(cadenceForExpression("cron(0 14 ? * MON *)")).toBe("weekly"); // staggered 14:00
    expect(cadenceForExpression("cron(0 15 ? * MON *)")).toBe("weekly"); // staggered 15:00
    expect(cadenceForExpression("cron(30 6 ? * TUE *)")).toBe("weekly"); // off-hour + numeric-free dow
    expect(cadenceForExpression("cron(0 15 ? * 2 *)")).toBe("weekly");   // numeric day-of-week
  });
  it("is round-trip consistent with cronForPreset", () => {
    for (const p of PRESETS) expect(cadenceForExpression(cronForPreset(p))).toBe(p);
  });
  it("returns 'custom' for ranges, lists, rate(...), and malformed input", () => {
    expect(cadenceForExpression("cron(0 13 ? * MON-FRI *)")).toBe("custom");
    expect(cadenceForExpression("cron(0 13 ? * MON,WED *)")).toBe("custom");
    expect(cadenceForExpression("rate(2 hours)")).toBe("custom");
    expect(cadenceForExpression("cron(weird)")).toBe("custom");
    expect(cadenceForExpression(null)).toBe("custom");
    expect(cadenceForExpression(undefined)).toBe("custom");
  });
});

describe("retuneCron", () => {
  it("preserves the existing minute + hour when the cadence changes (keeps the stagger)", () => {
    expect(retuneCron("cron(0 15 ? * MON *)", "daily")).toBe("cron(0 15 ? * * *)");
    expect(retuneCron("cron(30 14 ? * MON *)", "daily")).toBe("cron(30 14 ? * * *)");
  });
  it("keeps the existing day-of-week when moving to weekly, else defaults MON", () => {
    expect(retuneCron("cron(0 15 ? * FRI *)", "weekly")).toBe("cron(0 15 ? * FRI *)");
    expect(retuneCron("cron(0 15 ? * * *)", "weekly")).toBe("cron(0 15 ? * MON *)"); // daily source, no dow
  });
  it("keeps the existing day-of-month when moving to monthly, else defaults 1", () => {
    expect(retuneCron("cron(0 15 15 * ? *)", "monthly")).toBe("cron(0 15 15 * ? *)");
    expect(retuneCron("cron(0 15 ? * MON *)", "monthly")).toBe("cron(0 15 1 * ? *)"); // weekly source, no dom
  });
  it("falls back to the canonical 13:00 preset for rate(...) or unparseable input", () => {
    expect(retuneCron("rate(2 hours)", "weekly")).toBe(cronForPreset("weekly"));
    expect(retuneCron(null, "daily")).toBe(cronForPreset("daily"));
    expect(retuneCron("cron(weird)", "monthly")).toBe(cronForPreset("monthly"));
  });
});

// Type-level sanity: SchedulePreset is exactly the three presets.
const _p: SchedulePreset[] = ["daily", "weekly", "monthly"];
void _p;
