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
    });
  });

  it("defaults to the unfiltered set", () => {
    expect(parseFindingFilters(q(""))).toEqual({
      agent: undefined,
      region: undefined,
      severity: undefined,
      focus: undefined,
      showSuppressed: false,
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
    expect(parseFindingFilters(findingFilterParams(filters))).toEqual(filters);
  });
});
