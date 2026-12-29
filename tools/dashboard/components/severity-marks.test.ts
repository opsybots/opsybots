// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { SeverityMarks, severitySummaryLine } from "./severity-marks";
import type { SeverityCounts } from "@/lib/schema/findings";

const counts = (p: Partial<SeverityCounts>): SeverityCounts => ({
  critical: 0, high: 0, medium: 0, low: 0, info: 0, ...p,
});

describe("severitySummaryLine", () => {
  it("names criticals, highs, the rest, and the informational ones apart", () => {
    expect(severitySummaryLine(counts({ critical: 2, high: 5, medium: 2, info: 1 })))
      .toBe("2 critical · 5 high · 2 medium or low · 1 informational");
  });

  it("omits parts that are zero", () => {
    expect(severitySummaryLine(counts({ high: 2 }))).toBe("2 high");
  });

  it("describes a card with only low-severity findings", () => {
    expect(severitySummaryLine(counts({ medium: 3, low: 1 }))).toBe("4 medium or low");
  });

  it("calls informational findings informational", () => {
    expect(severitySummaryLine(counts({ info: 2 }))).toBe("2 informational");
    expect(severitySummaryLine(counts({ high: 1, info: 2 }))).toBe("1 high · 2 informational");
  });

  it("says nothing when there is nothing", () => {
    expect(severitySummaryLine(counts({}))).toBe("");
  });
});

/**
 * Every render passes `clear` explicitly, because the component does not derive it: counts alone
 * cannot tell a clean run from a failed one.
 */
function render(c: SeverityCounts, clear: boolean): string {
  return renderToStaticMarkup(createElement(SeverityMarks, { counts: c, clear }));
}

describe("SeverityMarks", () => {
  /** One mark per actionable finding. Seven marks for 2 critical + 5 high. */
  it("renders one mark per critical and high finding", () => {
    const html = render(counts({ critical: 2, high: 5, medium: 3 }), false);
    expect((html.match(/bg-sev-critical/g) ?? []).length).toBe(2);
    expect((html.match(/bg-sev-high/g) ?? []).length).toBe(5);
  });

  it("renders no mark for medium, low or info", () => {
    const html = render(counts({ critical: 1, medium: 9, low: 9, info: 9 }), false);
    expect(html).not.toContain("bg-sev-medium");
    expect(html).not.toContain("bg-sev-low");
    expect(html).not.toContain("bg-sev-info");
  });

  it("stays at one mark per finding on a large account", () => {
    const html = render(counts({ critical: 8, high: 7, medium: 20, low: 12, info: 5 }), false);
    expect((html.match(/bg-sev-critical/g) ?? []).length).toBe(8);
    expect((html.match(/bg-sev-high/g) ?? []).length).toBe(7);
  });

  it("shows the clear spacer instead of marks when nothing is actionable", () => {
    const html = render(counts({ medium: 4 }), true);
    expect(html).toContain('data-state="clear"');
    expect(html).not.toContain("bg-status-healthy");
    expect(html).not.toContain("bg-sev-critical");
    expect(html).not.toContain("bg-sev-high");
  });

  it("still names the tail beneath the clear spacer", () => {
    expect(render(counts({ medium: 4 }), true)).toContain("4 medium or low");
  });

  it("renders the spacer for an account with no findings at all", () => {
    expect(render(counts({}), true)).toContain('data-state="clear"');
  });
});

describe("SeverityMarks clear override", () => {
  /** A failed run reports zero criticals and highs but is not healthy: the caller's own status
   *  (which knows about run_status) must be able to veto the band even when counts alone would
   *  read as clear. */
  it("suppresses the clear branch with all-zero counts when clear is explicitly false", () => {
    const html = renderToStaticMarkup(
      createElement(SeverityMarks, { counts: counts({}), clear: false }),
    );
    expect(html).not.toContain('data-state="clear"');
    expect(html).not.toContain("bg-sev-");
  });

  it("takes the clear branch even with actionable counts when clear is explicitly true", () => {
    const html = renderToStaticMarkup(
      createElement(SeverityMarks, { counts: counts({ critical: 1 }), clear: true }),
    );
    expect(html).toContain('data-state="clear"');
    expect(html).not.toContain("bg-sev-critical");
  });

  /**
   * `clear` is REQUIRED, so there is no fallback left to reach. It used to default to
   * isClear(counts), which would have let the next caller silently reinstate a counts-only health
   * claim. `tsc` fails on an unused @ts-expect-error, so restoring the optional prop breaks the
   * typecheck here.
   */
  it("refuses to render without an explicit clear (type-level)", () => {
    // @ts-expect-error clear is required: the counts cannot decide health on their own.
    const el = createElement(SeverityMarks, { counts: counts({}) });
    expect(el).toBeTruthy();
  });
});
