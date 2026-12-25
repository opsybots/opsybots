// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  buildBriefActions,
  cappedScopeNote,
  findingsHrefForIds,
  parseFindingIds,
  parseFindingIdsTotal,
  FINDING_IDS_MAX,
  FINDING_IDS_TOTAL_PARAM,
} from "./brief-actions";
import type { RankedAction } from "./brief-actions";
import type { PriorityRow } from "./brief-compose";
import type { BriefNarrative } from "./brief-schema";

function action(over: Partial<RankedAction> = {}): RankedAction {
  return {
    title: "Rotate the over-privileged access key",
    rationale: "Standing credential risk that is quick to fix.",
    findingIds: ["demo-iam-admin-key", "demo-sec-public-bucket"],
    ...over,
  };
}

describe("buildBriefActions", () => {
  it("carries every finding id into the href, not just the first agent's", () => {
    // PriorityRow.agentId is group[0]'s, so an agent link would drop the second finding here.
    const [a] = buildBriefActions([action()]);
    expect(a!.href).toBe("/findings?ids=demo-iam-admin-key%2Cdemo-sec-public-bucket");
    expect(a!.findingCount).toBe(2);
  });

  it("ranks by position, so the card numbers what it actually shows", () => {
    const rows = ["a", "b", "c", "d", "e"].map((t) => action({ title: t }));
    expect(buildBriefActions(rows).map((x) => [x.rank, x.title])).toEqual([
      [1, "a"],
      [2, "b"],
      [3, "c"],
    ]);
  });

  it("drops a priority with no findings behind it rather than linking nowhere", () => {
    expect(buildBriefActions([action({ findingIds: [] })])).toEqual([]);
  });

  it("caps the ids it puts in one href", () => {
    const many = Array.from({ length: FINDING_IDS_MAX + 5 }, (_, i) => `f-${i}`);
    const [a] = buildBriefActions([action({ findingIds: many })]);
    expect(new URL(a!.href, "http://x").searchParams.get("ids")!.split(",")).toHaveLength(
      FINDING_IDS_MAX,
    );
    // The COUNT still reports the truth, so nothing downstream claims the cap is the whole group.
    expect(a!.findingCount).toBe(many.length);
  });

  // THE assertion that keeps this module a zero-dependency leaf usable by both shapes: the
  // snapshot branch hands it PriorityRows and a raw narrative hands it raw priorities. A signature
  // naming either type would force a full-tier read for the other.
  it("accepts a PriorityRow and a raw narrative priority alike", () => {
    const row: PriorityRow = {
      rank: 1,
      title: "From a snapshot",
      rationale: "r",
      severity: "critical",
      pillarId: "security",
      agentId: "iam-auditor",
      findingIds: ["a"],
      resources: [],
      impactUsd: null,
    };
    const raw: BriefNarrative["priorities"][number] = {
      title: "From a narrative",
      rationale: "r",
      findingIds: ["b"],
    };
    expect(buildBriefActions([row, raw]).map((x) => x.title)).toEqual([
      "From a snapshot",
      "From a narrative",
    ]);
  });
});

describe("a capped findings link says so (#789)", () => {
  const ids = (n: number) => Array.from({ length: n }, (_, i) => `f-${i}`);
  const params = (href: string) => new URL(href, "http://x").searchParams;

  it("carries the group's true size when it had to drop ids", () => {
    const p = params(findingsHrefForIds(ids(FINDING_IDS_MAX + 14)));
    expect(p.get("ids")!.split(",")).toHaveLength(FINDING_IDS_MAX);
    expect(p.get(FINDING_IDS_TOTAL_PARAM)).toBe(String(FINDING_IDS_MAX + 14));
  });

  it("carries no size when every id fit, including exactly at the cap", () => {
    for (const n of [1, FINDING_IDS_MAX]) {
      expect(params(findingsHrefForIds(ids(n))).has(FINDING_IDS_TOTAL_PARAM), `${n} ids`).toBe(false);
    }
  });

  it("carries a count and nothing else: no title or rationale travels in the URL", () => {
    // A priority's title can carry a customer resource name, so prose must not reach a query string.
    const [a] = buildBriefActions([action({ title: "Lock down bucket acme-prod-logs", findingIds: ids(25) })]);
    expect([...params(a!.href).keys()].sort()).toEqual([FINDING_IDS_TOTAL_PARAM, "ids"].sort());
    expect(a!.href).not.toContain("acme");
  });

  it("tells the reader the link held only the first ids of the group", () => {
    expect(cappedScopeNote(FINDING_IDS_MAX, 34)).toBe(
      `Only the first ${FINDING_IDS_MAX} of that action's 34 findings fit in one link.`,
    );
  });

  it("says nothing when the link was not capped", () => {
    expect(cappedScopeNote(3, null)).toBeNull();
    expect(cappedScopeNote(FINDING_IDS_MAX, FINDING_IDS_MAX)).toBeNull();
  });

  it("round-trips: what the link writes, the findings page reads back as a capped scope", () => {
    const p = params(findingsHrefForIds(ids(FINDING_IDS_MAX + 6)));
    const carried = parseFindingIds(p.get("ids") ?? undefined);
    const total = parseFindingIdsTotal(p.get(FINDING_IDS_TOTAL_PARAM) ?? undefined, carried.length);
    expect(cappedScopeNote(carried.length, total)).toBe(
      `Only the first ${FINDING_IDS_MAX} of that action's ${FINDING_IDS_MAX + 6} findings fit in one link.`,
    );
  });
});

describe("parseFindingIdsTotal", () => {
  it("reads a whole number above the ids carried", () => {
    expect(parseFindingIdsTotal("34", FINDING_IDS_MAX)).toBe(34);
  });

  it("ignores a missing, malformed or impossible count rather than claiming a cap", () => {
    for (const raw of [undefined, "", "abc", "3.5", "-40", "1e3", " 34", "34x"]) {
      expect(parseFindingIdsTotal(raw, FINDING_IDS_MAX), String(raw)).toBeNull();
    }
    // Not more than the ids carried, so nothing was dropped.
    expect(parseFindingIdsTotal(String(FINDING_IDS_MAX), FINDING_IDS_MAX)).toBeNull();
    expect(parseFindingIdsTotal("5", FINDING_IDS_MAX)).toBeNull();
    // Bounded, so a hand-edited URL cannot make the page print an absurd figure.
    expect(parseFindingIdsTotal("10000000", FINDING_IDS_MAX)).toBeNull();
  });
});

describe("parseFindingIds", () => {
  it("splits, trims and drops blanks", () => {
    expect(parseFindingIds("a, b ,,c")).toEqual(["a", "b", "c"]);
  });

  it("returns nothing for undefined or an empty string", () => {
    expect(parseFindingIds(undefined)).toEqual([]);
    expect(parseFindingIds("")).toEqual([]);
  });

  it("caps what it accepts, so a hand-edited URL cannot drive an unbounded filter", () => {
    const raw = Array.from({ length: FINDING_IDS_MAX + 10 }, (_, i) => `f-${i}`).join(",");
    expect(parseFindingIds(raw)).toHaveLength(FINDING_IDS_MAX);
  });
});
