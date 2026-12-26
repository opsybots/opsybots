// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, it, expect, vi } from "vitest";
import {
  cronToFriendly,
  formatDate,
  formatDateOnly,
  formatDateTime,
  formatDuration,
  formatNumber,
  formatRelativeTo,
  formatTokens,
  formatUsdMonthly,
  impactWording,
} from "./format";
import { formatAge } from "./fleet/health";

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
  // Fleet prints one scan's age on its card with this and under Schedules with formatAge, and once
  // said "5h ago" and "4h ago" for the same scan.
  it.each([
    [30_000, "just now"],
    [59.7 * 60_000, "59m ago"],
    [4 * 3_600_000 + 53 * 60_000, "4h ago"],
    [23.8 * 3_600_000, "23h ago"],
    [2.9 * 86_400_000, "2d ago"],
  ])("gives the same age as formatAge at %d ms", (ms, label) => {
    expect(formatRelativeTo(new Date(now.getTime() - ms), now)).toBe(label);
    expect(formatAge(ms)).toBe(label);
  });
  it("handles null/invalid", () => {
    expect(formatRelativeTo(null, now)).toBe("—");
    expect(formatRelativeTo("not-a-date", now)).toBe("—");
  });
});

// These run on the server and again in the reader's browser. A result that depends on where it runs
// makes React throw the server's page away, and leaves a server-only page in an unnamed time zone.
describe("dates and numbers read the same wherever they are formatted", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it.each(["UTC", "America/Chicago", "Asia/Tokyo"])("in %s", (tz) => {
    vi.stubEnv("TZ", tz);
    expect(formatDateTime("2026-12-25T18:28:11Z")).toBe("Dec 25, 2026, 18:28 UTC");
    expect(formatDateTime("2026-12-25T00:05:00Z")).toBe("Dec 25, 2026, 00:05 UTC");
    expect(formatDate("2026-12-25T23:30:00Z")).toBe("Dec 25, 2026");
    expect(formatDate("2026-12-25T00:30:00Z")).toBe("Dec 25, 2026");
  });

  it("in a browser set to another language", () => {
    const { DateTimeFormat, NumberFormat } = Intl;
    const dateSpy = vi.spyOn(Date.prototype, "toLocaleString").mockImplementation(function (this: Date, l, o) {
      return new DateTimeFormat(l ?? "de-DE", o).format(this);
    });
    const daySpy = vi.spyOn(Date.prototype, "toLocaleDateString").mockImplementation(function (this: Date, l, o) {
      return new DateTimeFormat(l ?? "de-DE", o).format(this);
    });
    const numberSpy = vi.spyOn(Number.prototype, "toLocaleString").mockImplementation(function (this: number, l, o) {
      return new NumberFormat(l ?? "de-DE", o).format(Number(this));
    });
    try {
      expect(formatDateTime("2026-12-25T18:28:11Z")).toBe("Dec 25, 2026, 18:28 UTC");
      expect(formatDate("2026-12-25T18:28:11Z")).toBe("Dec 25, 2026");
      expect(formatDateOnly("2026-12-25")).toBe("Dec 25, 2026");
      expect(formatUsdMonthly(-1234)).toBe("-$1,234/mo");
      expect(formatNumber(12345)).toBe("12,345");
    } finally {
      dateSpy.mockRestore();
      daySpy.mockRestore();
      numberSpy.mockRestore();
    }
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
