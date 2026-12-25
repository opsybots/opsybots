// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  acceptanceOf,
  acceptedResources,
  computeEffectiveSuppression,
  foundResourceIds,
  overlaySuppressions,
  type Acceptance,
} from "./suppression-overlay";
import type { Finding } from "./schema/findings";
import type { Suppression } from "./schema/suppressions";

function f(over: Partial<Finding> & { finding_id: string }): Finding {
  return {
    finding_id: over.finding_id,
    severity: over.severity ?? "high",
    title: over.title ?? "t",
    description: over.description ?? "d",
    resource: over.resource ?? { type: "aws:s3:bucket", ids: ["a", "b"], region: null },
    evidence: over.evidence ?? {},
    recommendation: over.recommendation ?? {
      summary: "s",
      confidence: "high",
      action_type: "manual_review",
      estimated_impact_usd_monthly: null,
    },
    tags: over.tags ?? [],
    metadata: over.metadata ?? null,
  };
}

function sup(over: Partial<Suppression> & { finding_id: string }): Suppression {
  return {
    finding_id: over.finding_id,
    mode: over.mode ?? "ack",
    resource_ids: over.resource_ids ?? null,
    reason: over.reason ?? "r",
    added_by: over.added_by ?? "u",
    added_at: over.added_at ?? "2026-01-01",
    expires_at: over.expires_at ?? null,
  };
}

const TODAY = "2026-07-01";

describe("computeEffectiveSuppression", () => {
  it("returns not-suppressed when nothing matches", () => {
    const r = computeEffectiveSuppression(f({ finding_id: "x" }), [sup({ finding_id: "other" })], TODAY);
    expect(r).toEqual({ suppressed: false, partially_suppressed: false });
  });

  it("marks suppressed for a whole ack match", () => {
    const r = computeEffectiveSuppression(f({ finding_id: "x" }), [sup({ finding_id: "x" })], TODAY);
    expect(r).toEqual({ suppressed: true, partially_suppressed: false });
  });

  it("marks suppressed for a whole drop match (overlay cannot remove; hides via filter)", () => {
    const r = computeEffectiveSuppression(f({ finding_id: "x" }), [sup({ finding_id: "x", mode: "drop" })], TODAY);
    expect(r).toEqual({ suppressed: true, partially_suppressed: false });
  });

  it("ignores an expired suppression", () => {
    const r = computeEffectiveSuppression(f({ finding_id: "x" }), [sup({ finding_id: "x", expires_at: "2020-01-01" })], TODAY);
    expect(r).toEqual({ suppressed: false, partially_suppressed: false });
  });

  it("marks partially_suppressed when a partial match leaves remaining ids", () => {
    const r = computeEffectiveSuppression(
      f({ finding_id: "x", resource: { type: "t", ids: ["a", "b"], region: null } }),
      [sup({ finding_id: "x", resource_ids: ["a"] })],
      TODAY,
    );
    expect(r).toEqual({ suppressed: false, partially_suppressed: true });
  });

  it("degrades a partial that removes ALL ids to whole-suppressed", () => {
    const r = computeEffectiveSuppression(
      f({ finding_id: "x", resource: { type: "t", ids: ["a", "b"], region: null } }),
      [sup({ finding_id: "x", resource_ids: ["a", "b"] })],
      TODAY,
    );
    expect(r).toEqual({ suppressed: true, partially_suppressed: false });
  });

  it("lets a whole match win over a partial match (mirrors the agent)", () => {
    const r = computeEffectiveSuppression(
      f({ finding_id: "x", resource: { type: "t", ids: ["a", "b"], region: null } }),
      [sup({ finding_id: "x", resource_ids: ["a"] }), sup({ finding_id: "x" })],
      TODAY,
    );
    expect(r).toEqual({ suppressed: true, partially_suppressed: false });
  });
});

// The same cases as the agents' own suite for `apply`, on purpose: the two have to agree.
describe("a finding that found more resources than it lists", () => {
  const FOUND = Array.from({ length: 214 }, (_, i) => `r${i}`);
  const LISTED = FOUND.slice(0, 200);
  const capped = (total_count: number | null | undefined) =>
    f({ finding_id: "x", resource: { type: "t", ids: LISTED, region: null, total_count } });
  const accept = (resource_ids: string[] | null, mode: "ack" | "drop" = "ack") => [
    sup({ finding_id: "x", resource_ids, mode }),
  ];
  const OPEN = { suppressed: false, partially_suppressed: true };
  const ACCEPTED = { suppressed: true, partially_suppressed: false };

  it.each(["ack", "drop"] as const)("stays open when every listed id is accepted (%s)", (mode) => {
    expect(computeEffectiveSuppression(capped(214), accept(LISTED, mode), TODAY)).toEqual(OPEN);
  });

  it("is accepted by an entry for the whole finding", () => {
    expect(computeEffectiveSuppression(capped(214), accept(null), TODAY)).toEqual(ACCEPTED);
  });

  it("is accepted by its listed ids when it lists everything it found", () => {
    expect(computeEffectiveSuppression(capped(200), accept(LISTED), TODAY)).toEqual(ACCEPTED);
  });

  it.each([null, undefined])("is accepted by its listed ids when the total is %s", (total) => {
    expect(computeEffectiveSuppression(capped(total), accept(LISTED), TODAY)).toEqual(ACCEPTED);
  });

  // What a run stores after taking the first n listed ids off.
  const afterRun = (n: number) =>
    f({
      finding_id: "x",
      resource: { type: "t", ids: LISTED.slice(n), region: null, total_count: 214 },
      metadata: { partially_suppressed: true, suppression: { removed_resource_ids: LISTED.slice(0, n) } },
    });

  it.each([100, 200])("is open and not pending when the %i accepted ids are the ones the run took off", (n) => {
    const out = overlaySuppressions([afterRun(n)], () => accept(LISTED.slice(0, n)), TODAY)[0]!;
    expect(out.metadata).toMatchObject({ ...OPEN, suppression_pending: false });
  });

  it.each([100, 200])("is pending when one of the %i ids the run took off is no longer accepted", (n) => {
    const out = overlaySuppressions([afterRun(n)], () => accept(LISTED.slice(1, n)), TODAY)[0]!;
    expect(out.metadata).toMatchObject({ ...OPEN, suppression_pending: true });
  });

  it("does not take accepted resources for unlisted ones", () => {
    // 3 found and all 3 listed: the last run took a and b off, and c is accepted now as well.
    const left = f({
      finding_id: "x",
      resource: { type: "t", ids: ["c"], region: null, total_count: 3 },
      metadata: { partially_suppressed: true, suppression: { removed_resource_ids: ["a", "b"] } },
    });
    expect(computeEffectiveSuppression(left, accept(["a", "b", "c"]), TODAY)).toEqual(ACCEPTED);
  });
});

describe("overlaySuppressions", () => {
  it("keeps baked flags unchanged when suppressionsFor returns null (read failed)", () => {
    const baked = f({ finding_id: "x", metadata: { suppressed: true } });
    const out = overlaySuppressions([baked], () => null, TODAY)[0]!;
    expect(out.metadata).toEqual({ suppressed: true }); // untouched, no suppression_pending
  });

  it("authoritatively un-suppresses when the suppression was deleted (empty list)", () => {
    const baked = f({ finding_id: "x", metadata: { suppressed: true } });
    const out = overlaySuppressions([baked], () => [], TODAY)[0]!;
    expect(out.metadata).toMatchObject({ suppressed: false, suppression_pending: true });
  });

  it("marks a newly-suppressed finding pending", () => {
    const fresh = f({ finding_id: "x" }); // metadata null
    const out = overlaySuppressions([fresh], () => [sup({ finding_id: "x" })], TODAY)[0]!;
    expect(out.metadata).toMatchObject({ suppressed: true, suppression_pending: true });
  });

  it("marks an already-applied suppression NOT pending", () => {
    const applied = f({ finding_id: "x", metadata: { suppressed: true } });
    const out = overlaySuppressions([applied], () => [sup({ finding_id: "x" })], TODAY)[0]!;
    expect(out.metadata).toMatchObject({ suppressed: true, suppression_pending: false });
  });

  it("flags a newly partially-suppressed finding pending", () => {
    const fresh = f({ finding_id: "x", resource: { type: "t", ids: ["a", "b"], region: null } });
    const out = overlaySuppressions(
      [fresh],
      () => [sup({ finding_id: "x", resource_ids: ["a"] })],
      TODAY,
    )[0]!;
    expect(out.metadata).toMatchObject({ partially_suppressed: true, suppression_pending: true });
  });

  describe("a finding the last run took a and b off, leaving c", () => {
    const left = f({
      finding_id: "x",
      resource: { type: "t", ids: ["c"], region: null },
      metadata: { partially_suppressed: true, suppression: { removed_resource_ids: ["a", "b"] } },
    });
    it.each([
      [["a", "b"], { suppressed: false, partially_suppressed: true, suppression_pending: false }],
      [["a"], { suppressed: false, partially_suppressed: true, suppression_pending: true }],
      [["c"], { suppressed: false, partially_suppressed: true, suppression_pending: true }],
      [["a", "b", "c"], { suppressed: true, partially_suppressed: false, suppression_pending: true }],
    ])("reads the entry that now covers %j", (ids, expected) => {
      const out = overlaySuppressions([left], () => [sup({ finding_id: "x", resource_ids: ids })], TODAY)[0]!;
      expect(out.metadata).toMatchObject(expected);
    });
  });

  it("preserves pre-existing non-suppression metadata keys through the overlay", () => {
    const input = f({ finding_id: "x", metadata: { custom_tag: "keep_me", suppressed: false } });
    const out = overlaySuppressions([input], () => [sup({ finding_id: "x" })], TODAY)[0]!;
    expect(out.metadata).toMatchObject({ custom_tag: "keep_me", suppressed: true });
  });

  it("does not mutate the input finding", () => {
    const input = f({ finding_id: "x", metadata: null });
    overlaySuppressions([input], () => [sup({ finding_id: "x" })], TODAY);
    expect(input.metadata).toBeNull();
  });
});

// The same cases as the agents' own suite for the saving, and then what an acceptance changed after the
// run does. The amount shown has to be the one the next scan writes.
describe("the amount on a finding someone accepted some of", () => {
  const costing = (
    ids: string[],
    usd: number | null,
    metadata: Finding["metadata"] = null,
    total_count: number | null = ids.length,
  ) =>
    f({
      finding_id: "x",
      resource: { type: "aws:rds:db", ids, region: null, total_count },
      recommendation: {
        summary: "s",
        confidence: "high",
        action_type: "manual_review",
        estimated_impact_usd_monthly: usd,
      },
      metadata,
    });
  const accept = (...resource_ids: string[]) => [sup({ finding_id: "x", resource_ids })];
  const whole = [sup({ finding_id: "x" })];
  const shown = (stored: Finding, suppressions: Suppression[] | null) =>
    overlaySuppressions([stored], () => suppressions, TODAY)[0]!.recommendation
      .estimated_impact_usd_monthly;

  const savings_by_id = { large: 657, small: 11.77125 };
  const pair = costing(["large", "small"], -668.77, { savings_by_id });
  const four = ["a", "b", "c", "d"];
  // 214 found and 200 listed, one of them worth $300 and the others $1.
  const listed = Array.from({ length: 200 }, (_, i) => `db-${i}`);
  const capped = costing(
    listed,
    -513,
    { savings_by_id: { ...Object.fromEntries(listed.map((id) => [id, 1])), "db-0": 300 } },
    214,
  );

  it.each<[string, Finding, Suppression[], number | null]>([
    ["the large one", pair, accept("large"), -11.77],
    ["the small one", pair, accept("small"), -657],
    ["none", pair, [], -668.77],
    ["one the finding does not have", pair, accept("deleted-last-week"), -668.77],
    ["the whole finding", pair, whole, -668.77],
    ["one of 214", capped, accept("db-0"), -213],
    ["every listed one of 214", capped, accept(...listed), -14],
    ["two, one with no amount", costing(four, -100, { savings_by_id: { a: 70 } }), accept("a", "b"), -50],
    ["one, in a run with no amounts", costing(four, -100), accept("a"), -75],
    ["one of 214, in a run with no amounts", costing(listed, -214, null, 214), accept("db-0"), -213],
    ["one of a positive amount", costing(["a", "b"], 100), accept("a"), 50],
    [
      "ones that add up to more than the total",
      costing(["a", "b", "c"], -30, { savings_by_id: { a: 15.01, b: 15.01, c: 0 } }),
      accept("a", "b"),
      0,
    ],
    [
      "one that is listed twice",
      costing(["a", "a", "b"], -30, { savings_by_id: { a: 20, b: 10 } }),
      accept("a"),
      -10,
    ],
    [
      "one named like something every object has",
      costing(["constructor", "b"], -30, { savings_by_id: { b: 10 } }),
      accept("constructor"),
      -15,
    ],
    ["one, on a finding with no amount", costing(four, null), accept("a"), null],
  ])("accepting %s", (_, stored, suppressions, expected) => {
    expect(shown(stored, suppressions)).toBe(expected);
  });

  it("rounds half a cent to the even one, as Python does", () => {
    expect(shown(costing(four, -24.5), accept("a", "b", "c"))).toBe(-6.12); // -6.125
    expect(shown(costing(four, -24.5), accept("a"))).toBe(-18.38); // -18.375
  });

  // What a run stores after taking the large one off.
  const afterRun = costing(
    ["small"],
    -11.77,
    {
      savings_by_id,
      partially_suppressed: true,
      suppression: { removed_resource_ids: ["large"], original_impact_usd_monthly: -668.77 },
    },
    2,
  );
  // The same for a run from before the amounts were stored.
  const afterOldRun = costing(
    ["b", "c", "d"],
    -75,
    {
      partially_suppressed: true,
      suppression: { removed_resource_ids: ["a"], original_impact_usd_monthly: -100 },
    },
    4,
  );

  it.each<[string, Finding, Suppression[] | null, number]>([
    ["is the same", afterRun, accept("large"), -11.77],
    ["is gone", afterRun, [], -668.77],
    ["has expired", afterRun, [sup({ finding_id: "x", resource_ids: ["large"], expires_at: "2020-01-01" })], -668.77],
    ["names the other one", afterRun, accept("small"), -657],
    ["names both", afterRun, accept("large", "small"), -668.77],
    ["covers the whole finding", afterRun, whole, -668.77],
    ["could not be read", afterRun, null, -11.77],
    ["is gone, in an old run", afterOldRun, [], -100],
    ["names one more, in an old run", afterOldRun, accept("a", "b"), -50],
  ])("when the entry the last run applied %s", (_, stored, suppressions, expected) => {
    expect(shown(stored, suppressions)).toBe(expected);
  });

  it("changes nothing else in the recommendation, nor the stored finding", () => {
    const before = structuredClone(pair);
    const out = overlaySuppressions([pair], () => accept("large"), TODAY)[0]!;
    expect(out.recommendation).toEqual({ ...before.recommendation, estimated_impact_usd_monthly: -11.77 });
    expect(pair).toEqual(before);
  });
});

describe("acceptedResources", () => {
  const found = f({ finding_id: "x", resource: { type: "t", ids: ["a", "b", "c"], region: null } });
  // What a run stores after taking a off.
  const afterRun = f({
    finding_id: "x",
    resource: { type: "t", ids: ["b", "c"], region: null, total_count: 3 },
    metadata: { partially_suppressed: true, suppression: { removed_resource_ids: ["a"] } },
  });
  const some = (resource_ids: string[], over: Partial<Suppression> = {}) =>
    sup({ finding_id: "x", resource_ids, ...over });

  it.each<[string, Finding, Suppression[] | null, string[]]>([
    ["nothing is accepted", found, [], []],
    ["the entry is for another finding", found, [sup({ finding_id: "y", resource_ids: ["a"] })], []],
    ["some were accepted after the last run", found, [some(["a"])], ["a"]],
    ["some were accepted before the last run", afterRun, [some(["a"])], ["a"]],
    ["the entry changed since the last run", afterRun, [some(["b"])], ["b"]],
    ["the entry is gone since the last run", afterRun, [], []],
    ["the entry has expired", afterRun, [some(["a"], { expires_at: "2020-01-01" })], []],
    ["the first entry has expired", found, [some(["a"], { expires_at: "2020-01-01" }), some(["b"])], ["b"]],
    ["two entries apply, and only the first counts", found, [some(["a"]), some(["b"])], ["a"]],
    ["the whole finding is accepted too", found, [some(["a"]), sup({ finding_id: "x" })], []],
    ["the entry covers all of them", found, [some(["a", "b", "c"])], []],
    ["the file could not be read", afterRun, null, ["a"]],
    ["the file could not be read, and the run took nothing off", found, null, []],
  ])("when %s", (_, finding, suppressions, expected) => {
    expect(acceptedResources(finding, suppressions, TODAY)).toEqual(expected);
  });
});

describe("acceptanceOf", () => {
  const found = f({ finding_id: "x", resource: { type: "t", ids: ["a", "b", "c"], region: null } });
  const scanAll = (original_severity: string) =>
    f({
      ...found,
      severity: "info",
      metadata: {
        suppressed: true,
        suppression: {
          mode: "ack", reason: "old", added_by: "sam", added_at: "2025-09-01", expires_at: null, original_severity,
        },
      },
    });
  const scanSome = (removed_resource_ids: string[], ids: string[]) =>
    f({
      ...found,
      resource: { type: "t", ids, region: null },
      metadata: {
        partially_suppressed: true,
        suppression: { reason: "old", added_by: "sam", expires_at: "2027-05-01", removed_resource_ids },
      },
    });
  const all = scanAll("medium");
  const partly = scanSome(["a"], ["b", "c"]);
  const whole = sup({ finding_id: "x" });
  const some = (resource_ids: string[], over: Partial<Suppression> = {}) =>
    sup({ finding_id: "x", resource_ids, ...over });

  const none = {
    reason: null, by: null, on: null, until: null, leftOutNextRun: false, originalSeverity: null, names: [], notListed: [],
  };
  const live = { ...none, reason: "r", by: "u", on: "2026-01-01" }; // sup()'s own details

  it.each<[string, Finding, Suppression[] | null, Acceptance | null]>([
    ["nobody suppressed it", found, [], null],
    ["suppressed since the scan", found, [whole], { ...live, state: "all" }],
    ["suppressed before the scan", all, [whole], { ...live, state: "all", originalSeverity: "medium" }],
    ["it was info before it was suppressed", scanAll("info"), [whole], { ...live, state: "all" }],
    ["some suppressed since the scan", found, [some(["a"])], { ...live, state: "some", names: ["a"] }],
    ["some suppressed before the scan", partly, [some(["a"])], { ...live, state: "some", names: ["a"] }],
    ["widened to the whole finding", partly, [whole], { ...live, state: "all" }],
    ["widened to every name", partly, [some(["a", "b", "c"])], { ...live, state: "all" }],
    ["narrowed to some", all, [some(["a"])], { ...live, state: "some", names: ["a"], originalSeverity: "medium" }],
    ["changed to another name", partly, [some(["b"])], { ...live, state: "some", names: ["b"] }],
    ["one name is not in the finding", found, [some(["a", "z", "z"])], { ...live, state: "some", names: ["a"], notListed: ["z"] }],
    ["no name is in the finding", found, [some(["z"])], { ...live, state: "some", notListed: ["z"] }],
    ["deleted, whole", all, [], { ...none, state: "removed", originalSeverity: "medium" }],
    ["expired, whole", all, [sup({ finding_id: "x", expires_at: "2020-01-01" })], { ...none, state: "removed", originalSeverity: "medium" }],
    ["deleted, some", partly, [], { ...none, state: "removed" }],
    ["deleted, but the scan took nothing off", scanSome([], ["a", "b", "c"]), [], null],
    ["the next scan drops it", found, [sup({ finding_id: "x", mode: "drop" })], { ...live, state: "all", leftOutNextRun: true }],
    ["drop, for every name", found, [some(["a", "b", "c"], { mode: "drop" })], { ...live, state: "all", leftOutNextRun: true }],
    ["drop, for some names only", found, [some(["a"], { mode: "drop" })], { ...live, state: "some", names: ["a"] }],
    [
      "drop, naming every listed id of a capped finding",
      f({ ...found, resource: { type: "t", ids: ["a", "b", "c"], region: null, total_count: 5 } }),
      [some(["a", "b", "c"], { mode: "drop" })],
      { ...live, state: "some", names: ["a", "b", "c"] },
    ],
    [
      "a whole ack entry beside a partial drop one",
      found,
      [some(["a"], { mode: "drop", reason: "part" }), sup({ finding_id: "x", reason: "whole" })],
      { ...live, state: "all", reason: "whole" },
    ],
    ["unreadable file, whole", all, null, { ...none, state: "all", reason: "old", by: "sam", on: "2025-09-01", originalSeverity: "medium" }],
    ["unreadable file, some", partly, null, { ...none, state: "some", reason: "old", by: "sam", until: "2027-05-01", names: ["a"] }],
    ["unreadable file, not suppressed", found, null, null],
  ])("%s", (_, stored, suppressions, expected) => {
    expect(acceptanceOf(stored, suppressions, TODAY)).toEqual(expected);
  });

  // A security group finding lists one ID for each open rule, so a group can be there twice.
  describe("a finding that lists one name twice", () => {
    const twice = f({
      ...found,
      resource: { type: "t", ids: ["a", "a", "b"], region: null, total_count: 3 },
    });
    // What a run stores after taking a off.
    const takenOff = scanSome(["a", "a"], ["b"]);

    it.each<[string, Finding, Suppression[] | null, Partial<Acceptance>]>([
      ["suppressed since the scan", twice, [some(["a"])], { state: "some", names: ["a"] }],
      ["suppressed by the scan", takenOff, [some(["a"])], { state: "some", names: ["a"] }],
      ["unreadable file", takenOff, null, { state: "some", names: ["a"] }],
      ["every name, since the scan", twice, [some(["a", "b"])], { state: "all", names: [] }],
      ["deleted since the scan", takenOff, [], { state: "removed", names: [] }],
    ])("names it once: %s", (_, stored, suppressions, expected) => {
      expect(acceptanceOf(stored, suppressions, TODAY)).toMatchObject(expected);
      expect(foundResourceIds(stored).sort()).toEqual(["a", "a", "b"]);
    });

    it("is suppressed whole when that is its only name", () => {
      const only = f({
        ...found,
        resource: { type: "t", ids: ["a", "a"], region: null, total_count: 2 },
      });
      expect(acceptanceOf(only, [some(["a"])], TODAY)).toMatchObject({ state: "all", names: [] });
    });
  });
});
