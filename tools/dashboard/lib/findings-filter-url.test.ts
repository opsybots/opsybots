// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { findingFilterParams, parseFindingFilters } from "./findings-filter-url";
import type { FindingFilters } from "./all-findings";

const q = (s: string) => new URLSearchParams(s);

describe("parseFindingFilters", () => {
  it("reads every filter the export route already speaks", () => {
    expect(
      parseFindingFilters(
        q("agent=cost-watchdog&region=us-east-1&severity=high&focus=actionable&showSuppressed=1"),
      ),
    ).toEqual({
      agent: "cost-watchdog",
      region: "us-east-1",
      severity: "high",
      focus: "actionable",
      showSuppressed: true,
      hideInfo: true,
    });
  });

  it("defaults to everything but the accepted and the informational", () => {
    expect(parseFindingFilters(q(""))).toEqual({
      agent: undefined,
      region: undefined,
      severity: undefined,
      focus: undefined,
      showSuppressed: false,
      hideInfo: true,
    });
  });

  // The export route validates severity with Severity.safeParse for the same reason: an
  // unrecognized value must not reach applyFilters and quietly match nothing.
  it("drops a severity that is not a real severity", () => {
    expect(parseFindingFilters(q("severity=catastrophic")).severity).toBeUndefined();
  });

  it('reads showSuppressed as exactly "1", matching the export route', () => {
    expect(parseFindingFilters(q("showSuppressed=1")).showSuppressed).toBe(true);
    expect(parseFindingFilters(q("showSuppressed=true")).showSuppressed).toBe(false);
  });

  it("shows the informational ones when asked, or where hiding them would leave nothing", () => {
    expect(parseFindingFilters(q("showInfo=1")).hideInfo).toBe(false);
    expect(parseFindingFilters(q("severity=info")).hideInfo).toBe(false);
    expect(parseFindingFilters(q(""), true).hideInfo).toBe(false);
    expect(parseFindingFilters(q("showInfo=0"), true).hideInfo).toBe(true);
    expect(parseFindingFilters(q("severity=info&showInfo=0")).hideInfo).toBe(true);
  });

  it("reads focus only for the one value that means anything", () => {
    expect(parseFindingFilters(q("focus=actionable")).focus).toBe("actionable");
    expect(parseFindingFilters(q("focus=everything")).focus).toBeUndefined();
  });
});

describe("findingFilterParams", () => {
  const empty: FindingFilters = { showSuppressed: false };

  it("writes nothing for the unfiltered set, so the clean URL stays clean", () => {
    expect(findingFilterParams(empty).toString()).toBe("");
  });

  it("omits showSuppressed when false rather than writing 0", () => {
    expect(findingFilterParams({ ...empty, agent: "x" }).toString()).toBe("agent=x");
  });

  it('serializes showSuppressed as exactly "1"', () => {
    expect(findingFilterParams({ showSuppressed: true }).toString()).toBe("showSuppressed=1");
  });

  // THE property that keeps the page URL and its CSV URL describing the same set.
  it("round-trips every filter back to itself", () => {
    const filters: FindingFilters = {
      agent: "iam-auditor",
      region: "eu-west-1",
      severity: "critical",
      focus: "actionable",
      showSuppressed: true,
    };
    for (const severity of ["critical", "info"] as const) {
      for (const hideInfo of [true, false]) {
        for (const byDefault of [true, false]) {
          const all = { ...filters, severity, hideInfo };
          expect(parseFindingFilters(findingFilterParams(all, byDefault), byDefault)).toEqual(all);
        }
      }
    }
  });

  // The export route has no page to take a default from, so the button's address must say it.
  it("tells the export route what a page that shows them by default is showing", () => {
    const onPage = parseFindingFilters(q(""), true);
    expect(parseFindingFilters(findingFilterParams(onPage)).hideInfo).toBe(false);
  });
});
