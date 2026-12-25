// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { safeNext } from "@/lib/auth/safe-next";
import { reportOpenHref } from "./open-href";

describe("reportOpenHref", () => {
  it("names the account and the week", () => {
    expect(reportOpenHref("111122223333", "2026-06-15")).toBe(
      "/api/reports/open?account=111122223333&week=2026-06-15",
    );
  });

  // This proves only that the link survives safeNext when a signed-out reader signs in, not that the
  // reader then lands on the right report.
  it("survives safeNext unchanged", () => {
    const href = reportOpenHref("111122223333", "2026-06-15");
    expect(safeNext(href)).toBe(href);
  });
});
