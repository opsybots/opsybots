// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { cronToFriendly, formatDuration, formatTokens, formatRelativeTo, impactWording } from "./format";

describe("cronToFriendly", () => {
  it("weekly on a named day", () => {
    expect(cronToFriendly("cron(0 8 ? * MON *)")).toBe("Weekly · Mon 08:00 UTC");
  });
  it("daily at a time", () => {
    expect(cronToFriendly("cron(0 8 * * ? *)")).toBe("Daily · 08:00 UTC");
  });
  it("passes through rate expressions", () => {
    expect(cronToFriendly("rate(1 day)")).toBe("Every 1 day");
  });
  it("falls back to the raw expression", () => {
    expect(cronToFriendly("cron(weird)")).toBe("cron(weird)");
  });
});

describe("formatDuration", () => {
  it("seconds over a minute", () => expect(formatDuration(75.6)).toBe("1m 16s"));
  it("sub-minute", () => expect(formatDuration(42)).toBe("42s"));
});

describe("formatTokens", () => {
  it("thousands", () => expect(formatTokens(29205)).toBe("29.2k"));
  it("small", () => expect(formatTokens(812)).toBe("812"));
});

describe("formatRelativeTo", () => {
  const now = new Date("2026-07-09T12:00:00Z");
  it("formats minutes, hours, days against the given now", () => {
    expect(formatRelativeTo("2026-07-09T11:59:40Z", now)).toBe("just now");
    expect(formatRelativeTo("2026-07-09T11:23:00Z", now)).toBe("37m ago");
    expect(formatRelativeTo("2026-07-09T06:00:00Z", now)).toBe("6h ago");
    expect(formatRelativeTo("2026-07-07T12:00:00Z", now)).toBe("2d ago");
  });
  it("formats future times", () => {
    expect(formatRelativeTo("2026-07-09T13:00:00Z", now)).toBe("in 1h");
  });
  it("handles null/invalid", () => {
    expect(formatRelativeTo(null, now)).toBe("—");
    expect(formatRelativeTo("not-a-date", now)).toBe("—");
  });
});

describe("impactWording", () => {
  it.each([
    [-48, "manual_review", { row: "saves $48/mo", open: "Saves about $48 a month", saves: true }],
    [-1234.4, "auto_remediable", { row: "saves $1,234/mo", open: "Saves about $1,234 a month", saves: true }],
    [30, "manual_review", { row: "$30/mo", open: "Cost impact: $30 a month", saves: false }],
    [-30, "informational", { row: "$30/mo", open: "Cost impact: $30 a month", saves: false }],
    [-0.4, "manual_review", null],
    [0, "manual_review", null],
    [null, "manual_review", null],
    [undefined, "manual_review", null],
  ] as const)("words %s for %s", (estimated_impact_usd_monthly, action_type, expected) => {
    expect(impactWording({ action_type, estimated_impact_usd_monthly })).toEqual(expected);
  });
});
