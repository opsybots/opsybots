// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { isWeekStart, weekStartOf, weekLabelOf } from "./week";

// 2026-06-15 is a Monday; 2026-06-21 is that week's Sunday.
describe("weekStartOf", () => {
  it("maps a Monday to itself", () => {
    expect(weekStartOf(new Date("2026-06-15T09:00:00Z"))).toBe("2026-06-15");
  });
  it("maps every day Tue..Sun back to that week's Monday", () => {
    expect(weekStartOf(new Date("2026-06-16T00:00:00Z"))).toBe("2026-06-15");
    expect(weekStartOf(new Date("2026-06-17T12:00:00Z"))).toBe("2026-06-15");
    expect(weekStartOf(new Date("2026-06-21T23:59:59Z"))).toBe("2026-06-15");
  });
  it("ignores time-of-day (UTC)", () => {
    expect(weekStartOf(new Date("2026-06-16T23:59:59Z"))).toBe("2026-06-15");
  });
  it("crosses a month boundary (Wed 2026-07-01 -> Mon 2026-06-29)", () => {
    expect(weekStartOf(new Date("2026-07-01T12:00:00Z"))).toBe("2026-06-29");
  });
  it("crosses a year boundary (Thu 2026-01-01 -> Mon 2025-12-29)", () => {
    expect(weekStartOf(new Date("2026-01-01T12:00:00Z"))).toBe("2025-12-29");
  });
});

describe("weekLabelOf", () => {
  it("renders a human, em-dash-free week label", () => {
    expect(weekLabelOf("2026-06-15")).toBe("Week of June 15");
    expect(weekLabelOf("2025-12-29")).toBe("Week of December 29");
  });
});

describe("isWeekStart", () => {
  it("is true for a real Monday only", () => {
    expect(isWeekStart("2026-06-15")).toBe(true);
    for (const day of ["2026-06-16", "2026-02-30", "2026-11-99", "2026-13-01", ""]) expect(isWeekStart(day), day).toBe(false);
  });
});
