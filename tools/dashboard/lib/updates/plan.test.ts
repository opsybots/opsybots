// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { compareRelease, lineOf, parseRelease } from "@/lib/install/versions";
import { DASHBOARD_ROOT } from "@/test/source-scan";
import { PUBLIC_DASHBOARD_FROM, planUpdate, type UpdatePlan } from "./plan";
import type { IndexLine, IndexRelease, ReleaseIndex, ReleaseKind } from "./release-index";

/**
 * planUpdate (customer-edition check-in and updates spec 4.5; the cases are spec section 6's
 * `planUpdate` list). A pure function over the running version, the stored index and which bucket
 * the stack loads from, so every row below is data and no row opens a socket.
 */

/** A release as the table writes it: "v0.42.1", or a [version, kind] pair for a non-default kind. */
type R = string | [version: string, kind: ReleaseKind];

/**
 * An index built the way record.py's `build_index` would: newest line and newest release first, a
 * line's first release date rising with its number (30 days apart), `latest` the line's highest
 * version, and a patch is "maintenance" while an X.Y.0 is "feature" unless the row says otherwise.
 */
function indexOf(releases: R[]): ReleaseIndex {
  const parsed = releases.map((r) => {
    const [version, kind] = typeof r === "string" ? [r, undefined] : r;
    const release = parseRelease(version)!;
    return { version, release, kind: kind ?? (release.patch === 0 ? "feature" : "maintenance") };
  });
  const lineNames = [...new Set(parsed.map((p) => lineOf(p.release)))];
  const lineOrder = lineNames.sort((a, b) => compareLines(a, b));
  const dateOf = (line: string): string =>
    new Date(Date.UTC(2026, 0, 1) + lineOrder.indexOf(line) * 30 * 86_400_000).toISOString().slice(0, 10);
  const lines: IndexLine[] = [...lineOrder].reverse().map((line) => {
    const top = parsed
      .filter((p) => lineOf(p.release) === line)
      .sort((a, b) => compareRelease(b.release, a.release))[0]!;
    return { line, firstReleasedOn: dateOf(line), supportEndsOn: null, latest: top.version };
  });
  const sorted: IndexRelease[] = [...parsed]
    .sort((a, b) => compareRelease(b.release, a.release))
    .map((p) => ({
      version: p.version,
      line: lineOf(p.release),
      releasedOn: dateOf(lineOf(p.release)),
      kind: p.kind,
      advisories: p.kind === "security" ? ["OPSYBOTS-2026-001"] : [],
    }));
  return { updatedAt: "2026-10-19T02:18:26Z", lines, releases: sorted };
}

function compareLines(a: string, b: string): number {
  const [am, an] = a.split(".").map(Number);
  const [bm, bn] = b.split(".").map(Number);
  return am! - bm! || an! - bn!;
}

const NONE: UpdatePlan = { target: null, security: false };

function planned(version: string, kind: ReleaseKind) {
  return { version, line: lineOf(parseRelease(version)!), kind };
}

interface Row {
  name: string;
  running: string;
  releases: R[];
  ownBucket?: boolean;
  /** Only the fields that differ from NONE. */
  expect: Partial<UpdatePlan>;
}

const ROWS: Row[] = [
  // Nothing to offer.
  {
    name: "nothing newer: the running release is the newest",
    running: "v0.42.0",
    releases: ["v0.42.0", "v0.41.0"],
    expect: {},
  },
  {
    name: "an empty index offers nothing",
    running: "v0.42.0",
    releases: [],
    expect: {},
  },

  // Interim and 0.x lines: the newest candidate on any line.
  {
    name: "a patch on the running line",
    running: "v0.42.0",
    releases: ["v0.42.1", "v0.42.0"],
    expect: { target: planned("v0.42.1", "maintenance") },
  },
  {
    name: "a covered newer line",
    running: "v0.41.0",
    releases: ["v0.42.0", "v0.41.0"],
    expect: { target: planned("v0.42.0", "feature") },
  },
  {
    name: "a covered newer line with its own patch: the patch is the newest",
    running: "v0.41.0",
    releases: ["v0.42.1", "v0.42.0", "v0.41.0"],
    expect: { target: planned("v0.42.1", "maintenance") },
  },

  // Security.
  {
    name: "a security release inside the range (after the running version, up to the target)",
    running: "v0.40.0",
    releases: ["v0.42.0", ["v0.41.1", "security"], "v0.41.0", "v0.40.0"],
    expect: { target: planned("v0.42.0", "feature"), security: true },
  },
  {
    name: "the target is itself the security release",
    running: "v0.42.0",
    releases: [["v0.42.1", "security"], "v0.42.0"],
    expect: { target: planned("v0.42.1", "security"), security: true },
  },
  {
    name: "a security release at the running version does not count: the update is after it",
    running: "v0.42.0",
    releases: ["v0.42.1", ["v0.42.0", "security"]],
    expect: { target: planned("v0.42.1", "maintenance") },
  },

  // Before v1.0.0 the dashboard template is only in OpsyBots' private bucket.
  {
    name: "below v1.0.0 with OpsyBots' bucket: withheld",
    running: "v0.42.0",
    releases: ["v0.43.0", "v0.42.0"],
    ownBucket: false,
    expect: {},
  },
  {
    name: "below v1.0.0 with the customer's own bucket: offered",
    running: "v0.42.0",
    releases: ["v0.43.0", "v0.42.0"],
    ownBucket: true,
    expect: { target: planned("v0.43.0", "feature") },
  },
  {
    name: "v1.0.0 itself is public: offered with OpsyBots' bucket, and the withheld 0.x patch is skipped",
    running: "v0.43.0",
    releases: ["v1.0.0", "v0.43.1", "v0.43.0"],
    ownBucket: false,
    expect: { target: planned("v1.0.0", "feature") },
  },
  {
    name: "a security release withheld from the bucket still counts when the target is public",
    running: "v0.42.0",
    releases: ["v1.0.0", ["v0.43.0", "security"], "v0.42.0"],
    ownBucket: false,
    expect: { target: planned("v1.0.0", "feature"), security: true },
  },

  // Never at or below the running version.
  {
    name: "running ahead of the whole index",
    running: "v0.43.0",
    releases: ["v0.42.1", "v0.42.0"],
    expect: {},
  },
  {
    name: "a patch below the running version on an older line is not offered",
    running: "v0.42.0",
    releases: ["v0.42.0", "v0.41.5", "v0.41.0"],
    expect: {},
  },
  {
    name: "a canary's suffix is ignored: its numbers are the running version",
    running: "v0.43.0-main.abc1234",
    releases: ["v0.43.0", "v0.42.0"],
    expect: {},
  },
  {
    name: "numbers compare as numbers: v0.10.0 is newer than v0.9.0",
    running: "v0.9.0",
    releases: ["v0.10.0", "v0.9.0"],
    expect: { target: planned("v0.10.0", "feature") },
  },

  // The newest release wins whatever its line: only the newest one gets fixes.
  {
    name: "a newer line beats a patch on the running line",
    running: "v2.0.0",
    releases: ["v2.1.0", "v2.0.1", "v2.0.0"],
    expect: { target: planned("v2.1.0", "feature") },
  },
  {
    name: "a newer major line is offered from an X.0 line and from any other",
    running: "v2.0.0",
    releases: ["v3.1.0", "v3.0.0", "v2.1.0", "v2.0.0"],
    expect: { target: planned("v3.1.0", "feature") },
  },
  {
    name: "a security patch on the running line is flagged when a newer line is the target",
    running: "v2.0.0",
    releases: ["v2.1.0", ["v2.0.1", "security"], "v2.0.0"],
    expect: { target: planned("v2.1.0", "feature"), security: true },
  },
  {
    name: "a running line the index does not list, as every line before v2.0.0 is: the newest release",
    running: "v1.8.0",
    releases: ["v2.0.1", "v2.0.0"],
    expect: { target: planned("v2.0.1", "maintenance") },
  },
  {
    name: "an X.0 running line the index does not list is no exception",
    running: "v1.0.0",
    releases: ["v2.1.0", "v2.0.0"],
    expect: { target: planned("v2.1.0", "feature") },
  },
];

function runRow(row: Row, over: { reverse?: boolean; badLatest?: boolean } = {}): UpdatePlan | null {
  const index = indexOf(row.releases);
  if (over.reverse) {
    index.releases.reverse();
    index.lines.reverse();
  }
  // `latest` is a convenience for readers; planUpdate must not lean on it.
  if (over.badLatest) index.lines = index.lines.map((l) => ({ ...l, latest: "v0.0.1" }));
  return planUpdate({
    running: row.running,
    index,
    ownBucket: row.ownBucket ?? true,
  });
}

describe("planUpdate (spec 4.5)", () => {
  it.each(ROWS)("$name", (row) => {
    expect(runRow(row)).toEqual({ ...NONE, ...row.expect });
  });

  it("gives the same answer for every row whatever order the index lists lines and releases in", () => {
    for (const row of ROWS) {
      expect(runRow(row, { reverse: true }), row.name).toEqual({ ...NONE, ...row.expect });
    }
  });

  it("does not lean on a line's `latest`: it need not be in the releases or the highest", () => {
    for (const row of ROWS) {
      expect(runRow(row, { badLatest: true }), row.name).toEqual({ ...NONE, ...row.expect });
    }
  });

  it("never offers a release at or below the running version, in any row", () => {
    for (const row of ROWS) {
      const plan = runRow(row)!;
      const running = parseRelease(row.running)!;
      if (plan.target) expect(compareRelease(parseRelease(plan.target.version)!, running), row.name).toBeGreaterThan(0);
    }
  });

  it("returns exactly the version, line and kind of a release", () => {
    const plan = runRow(ROWS.find((r) => r.name === "a patch on the running line")!)!;
    expect(Object.keys(plan.target!).sort()).toEqual(["kind", "line", "version"]);
  });

  it("gives no plan for a version that is not a product version (a development build)", () => {
    const index = indexOf(["v0.42.0"]);
    for (const running of ["dev", "development", "", "0.42.0", "v0.42", "v0.42.0.1", "v01.2.3", "latest"]) {
      expect(planUpdate({ running, index, ownBucket: true }), running).toBeNull();
    }
  });

  it("does not mutate the index it is given", () => {
    const index = indexOf(["v1.1.0", "v1.0.1", "v1.0.0"]);
    const before = JSON.stringify(index);
    planUpdate({ running: "v1.0.0", index, ownBucket: true });
    expect(JSON.stringify(index)).toBe(before);
  });
});

describe("PUBLIC_DASHBOARD_FROM agrees with tools/release/layout.py", () => {
  // Release engineering decision 14: the dashboard template is private until v1.0.0. The writer's
  // constant decides where the template is published, so this copy must follow it.
  const LAYOUT_PY = join(DASHBOARD_ROOT, "..", "release", "layout.py");

  it("is v1.0.0", () => {
    expect(PUBLIC_DASHBOARD_FROM).toBe("v1.0.0");
  });

  it("is the version layout.py publishes the dashboard publicly from", () => {
    const source = readFileSync(LAYOUT_PY, "utf8");
    const matches = [...source.matchAll(/^PUBLIC_DASHBOARD_FROM = Version\((\d+), (\d+), (\d+)\)/gm)];
    expect(matches, "layout.py defines PUBLIC_DASHBOARD_FROM exactly once, as Version(X, Y, Z)").toHaveLength(1);
    const [, major, minor, patch] = matches[0]!;
    expect(PUBLIC_DASHBOARD_FROM).toBe(`v${major}.${minor}.${patch}`);
  });
});
