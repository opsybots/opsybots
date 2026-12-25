// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { PRACTICE_VIEWS, filterPracticeRows, parsePracticeView } from "./practice-filter";
import type { PracticeRow, PracticeStatus } from "./practices";

const row = (status: PracticeStatus, id: string) => ({ id, status }) as PracticeRow;
const ALL = [
  row("gap", "gap"),
  row("not_verified", "unver"),
  row("in_place", "ok"),
  row("accepted", "acc"),
  row("not_checked", "none"),
];

describe("parsePracticeView", () => {
  it("defaults to all, which is the deliberate default", () => {
    expect(parsePracticeView(undefined)).toBe("all");
    expect(parsePracticeView("")).toBe("all");
  });

  // The Overview's Best Practices card links /practices?only=gaps, and bookmarks exist. The
  // value stays "gaps" even though the segment reads "Needs attention".
  it("keeps honouring the existing ?only=gaps value", () => {
    expect(parsePracticeView("gaps")).toBe("attention");
  });

  it("reads the in-place value", () => {
    expect(parsePracticeView("in-place")).toBe("in-place");
  });

  it("falls back to all for an unrecognized value rather than showing nothing", () => {
    expect(parsePracticeView("nonsense")).toBe("all");
  });
});

describe("filterPracticeRows", () => {
  it("shows everything under all", () => {
    expect(filterPracticeRows(ALL, "all")).toHaveLength(5);
  });

  it("needs-attention is gaps and unverified, the same set ?only=gaps always meant", () => {
    expect(filterPracticeRows(ALL, "attention").map((r) => r.id)).toEqual(["gap", "unver"]);
  });

  // THE assertion that keeps a label from overclaiming: a not_checked row under a heading
  // reading "No gaps found" would be a false claim of health, the one bug class this product must
  // not ship. accepted is excluded for the same reason: it is not in place.
  it("in-place is in_place literally, never accepted or not_checked", () => {
    expect(filterPracticeRows(ALL, "in-place").map((r) => r.id)).toEqual(["ok"]);
  });
});

describe("PRACTICE_VIEWS", () => {
  it("lists three segments in order, with All first", () => {
    expect(PRACTICE_VIEWS.map((v) => v.id)).toEqual(["all", "attention", "in-place"]);
    expect(PRACTICE_VIEWS.map((v) => v.label)).toEqual(["All", "Needs attention", "No gaps found"]);
  });

  it("links All at the bare path, so the default view has no query string", () => {
    expect(PRACTICE_VIEWS[0]!.href).toBe("/practices");
    expect(PRACTICE_VIEWS[1]!.href).toBe("/practices?only=gaps");
    expect(PRACTICE_VIEWS[2]!.href).toBe("/practices?only=in-place");
  });

  it("round-trips every segment's own href back to itself", () => {
    for (const v of PRACTICE_VIEWS) {
      const only = new URL(v.href, "http://x").searchParams.get("only") ?? undefined;
      expect(parsePracticeView(only)).toBe(v.id);
    }
  });
});
