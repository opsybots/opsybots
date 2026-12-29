// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { ReportList, changeLabel } from "./report-list";
import type { ReportListItem } from "@/lib/report-history";

function item(over: Partial<ReportListItem> = {}): ReportListItem {
  return {
    snapshotDate: "2026-12-28",
    status: "risk",
    criticals: 0,
    highs: 6,
    costUsd: null,
    verdict: "Six high findings are open.",
    change: null,
    ...over,
  } as ReportListItem;
}

const html = (items: ReportListItem[]) => renderToStaticMarkup(createElement(ReportList, { items }));
const text = (items: ReportListItem[]) => html(items).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

describe("ReportList", () => {
  it("says what moved since the report before, and nothing when nothing did", () => {
    expect(changeLabel(-4)).toBe("4 fewer");
    expect(changeLabel(3)).toBe("3 more");
    expect(changeLabel(0)).toBeNull();
    expect(changeLabel(null)).toBeNull();
  });

  it("gives each week its counts, its change and its whole verdict, and links to it", () => {
    const out = text([item({ criticals: 2, change: -4 })]);
    expect(out).toContain("Week of December 28");
    expect(out).toContain("2 critical");
    expect(out).toContain("6 high");
    expect(out).toContain("4 fewer");
    expect(out).toContain("Six high findings are open.");
    expect(html([item()])).toContain('href="/reports/2026-12-28"');
    expect(html([item()])).not.toContain("truncate");
  });

  it("leaves out a count of zero and savings of zero", () => {
    const out = text([item({ costUsd: 0 })]);
    expect(out).not.toContain("0 critical");
    expect(out).not.toContain("savings");
    expect(text([item({ costUsd: 39 })])).toContain("$39/mo savings");
  });

  it("names the year only where it is not the newest report's", () => {
    const out = text([item({ snapshotDate: "2027-01-04" }), item({ snapshotDate: "2026-12-28" })]);
    expect(out).toContain("Week of January 4 ");
    expect(out).toMatch(/Week of December 28 ?, 2026/);
  });

  it("says so when there are no reports yet", () => {
    expect(text([])).toContain("No reports yet");
  });
});
