// SPDX-License-Identifier: Apache-2.0
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import { FindingsSummaryBar } from "./findings-summary-bar";

// A bare date would be tomorrow's for someone in New York who scans in the evening.
it("says which time zone its scan date is in", () => {
  const html = renderToStaticMarkup(
    createElement(FindingsSummaryBar, {
      summary: {
        total: 1,
        severityCounts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
        agentCount: 1,
        regionCount: 1,
      } as Parameters<typeof FindingsSummaryBar>[0]["summary"],
      asOf: "2026-12-26T01:00:00Z",
    }),
  );
  expect(html).toContain("as of Dec 26, 2026, 01:00 UTC");
});
