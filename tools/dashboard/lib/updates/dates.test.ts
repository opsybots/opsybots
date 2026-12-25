// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { CalendarDate, UtcInstant } from "./dates";
import { RELEASE_LINE } from "./release-line";

describe("CalendarDate", () => {
  it.each(["2026-12-24", "2028-02-29"])("takes %s", (s) => {
    expect(CalendarDate.safeParse(s).success).toBe(true);
  });

  it.each(["2026-02-29", "2026-02-30", "2026-13-01", "2026-1-1", "2026-12-24T00:00:00Z", ""])("refuses %j", (s) => {
    expect(CalendarDate.safeParse(s).success).toBe(false);
  });

  it("takes this build's own release date", () => {
    expect(CalendarDate.safeParse(RELEASE_LINE.firstReleasedOn).success).toBe(true);
  });
});

describe("UtcInstant", () => {
  it("takes a whole second in UTC", () => {
    expect(UtcInstant.safeParse("2026-12-24T10:00:00Z").success).toBe(true);
  });

  it.each(["2026-12-24T25:00:00Z", "2026-02-30T10:00:00Z", "2026-12-24T10:00:00.123Z", "2026-12-24T10:00:00+01:00", "2026-12-24"])(
    "refuses %j",
    (s) => {
      expect(UtcInstant.safeParse(s).success).toBe(false);
    },
  );
});
