// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { FindingsTrendChart } from "./findings-trend";
import { buildFindingsTrend } from "@/lib/findings-trend";

const trend = buildFindingsTrend(
  [
    { week: "2026-12-07", criticals: 2, highs: 7 },
    { week: "2026-12-14", criticals: 0, highs: 0 },
    // No report for December 21.
    { week: "2026-12-28", criticals: 0, highs: 6 },
  ],
  "2026-12-28",
)!;
const out = renderToStaticMarkup(createElement(FindingsTrendChart, { trend }));

describe("FindingsTrendChart", () => {
  it("makes each column a link to its report, named by its counts", () => {
    expect(out).toContain('aria-label="Week of December 7: 2 critical, 7 high"');
    expect(out).toContain('href="/reports/2026-12-07"');
    expect(out.match(/href="\/reports\//g)).toHaveLength(3);
  });

  it("tells a week with no report from a week with nothing open", () => {
    expect(out).toContain("Week of December 21: no report");
    expect(out).toContain('aria-label="Week of December 14: 0 critical, 0 high"');
    expect(out.match(/bg-status-healthy/g)).toHaveLength(1);
  });

  it("names both colours and draws only the ones there is something to draw for", () => {
    expect(out).toContain("Critical</li>");
    expect(out).toContain("High</li>");
    // The key, and one column.
    expect(out.match(/bg-trend-critical/g)).toHaveLength(2);
    // The key, and two columns.
    expect(out.match(/bg-trend-high/g)).toHaveLength(3);
  });
});
