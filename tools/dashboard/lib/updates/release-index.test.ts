// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseReleaseIndex, releaseIndexUrl } from "./release-index";

/** The live us-east-1 index of 2026-10-19, copied verbatim: the shape tools/release/record.py writes. */
const FIXTURE_TEXT = readFileSync(join(__dirname, "test", "index-v0.42.0.json"), "utf8");

function fixture(): Record<string, unknown> {
  return JSON.parse(FIXTURE_TEXT) as Record<string, unknown>;
}

type Obj = Record<string, unknown>;

/** The fixture with `change` applied to a deep copy, so no test can leak into another. */
function mutated(change: (index: { lines: Obj[]; releases: Obj[] } & Obj) => void): unknown {
  const index = fixture() as { lines: Obj[]; releases: Obj[] } & Obj;
  change(index);
  return index;
}

describe("releaseIndexUrl", () => {
  it("names the region's own public artifacts bucket", () => {
    expect(releaseIndexUrl("us-east-1")).toBe(
      "https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com/releases/index.json",
    );
    expect(releaseIndexUrl("eu-central-1")).toBe(
      "https://opsybots-artifacts-eu-central-1.s3.eu-central-1.amazonaws.com/releases/index.json",
    );
  });
});

describe("parseReleaseIndex: the live index", () => {
  it("reads seven lines and seven releases, newest first", () => {
    const index = parseReleaseIndex(fixture());
    expect(index).not.toBeNull();
    expect(index!.updatedAt).toBe("2026-10-19T02:18:26Z");
    expect(index!.lines).toHaveLength(7);
    expect(index!.releases).toHaveLength(7);
    expect(index!.releases.map((r) => r.version)).toEqual([
      "v0.42.0",
      "v0.41.0",
      "v0.40.0",
      "v0.39.0",
      "v0.38.0",
      "v0.37.0",
      "v0.36.0",
    ]);
    expect(index!.lines.map((l) => l.line)).toEqual(["0.42", "0.41", "0.40", "0.39", "0.38", "0.37", "0.36"]);
  });

  it("reads each field of a line and a release", () => {
    const index = parseReleaseIndex(fixture())!;
    expect(index.lines[0]).toEqual({
      line: "0.42",
      firstReleasedOn: "2026-10-19",
      supportEndsOn: null,
      latest: "v0.42.0",
    });
    expect(index.releases[0]).toEqual({
      version: "v0.42.0",
      line: "0.42",
      releasedOn: "2026-10-19",
      kind: "feature",
      advisories: [],
    });
  });

  it("reads the file as bytes on disk, which is what the bucket serves", () => {
    expect(parseReleaseIndex(JSON.parse(FIXTURE_TEXT))).not.toBeNull();
  });
});

describe("parseReleaseIndex: order", () => {
  it("orders versions by number, never as text (v0.10.0 is newer than v0.9.0)", () => {
    const index = parseReleaseIndex({
      schema: 1,
      updatedAt: "2026-10-19T02:18:26Z",
      lines: [
        { line: "0.9", firstReleasedOn: "2026-09-01", latest: "v0.9.0" },
        { line: "0.10", firstReleasedOn: "2026-10-01", latest: "v0.10.0" },
      ],
      releases: [
        { version: "v0.9.0", line: "0.9", releasedOn: "2026-09-01", kind: "feature", advisories: [] },
        { version: "v0.10.0", line: "0.10", releasedOn: "2026-10-01", kind: "feature", advisories: [] },
      ],
    });
    expect(index).not.toBeNull();
    expect(index!.releases.map((r) => r.version)).toEqual(["v0.10.0", "v0.9.0"]);
    expect(index!.lines.map((l) => l.line)).toEqual(["0.10", "0.9"]);
  });

  it("puts a patch above the feature release of its line, and a newer line above both", () => {
    const index = parseReleaseIndex(
      mutated((i) => {
        i.releases.reverse();
        i.releases.push({
          version: "v0.41.1",
          line: "0.41",
          releasedOn: "2026-10-18",
          kind: "security",
          advisories: ["CVE-2026-12345"],
        });
        i.lines[1]!.latest = "v0.41.1";
      }),
    );
    expect(index).not.toBeNull();
    expect(index!.releases.map((r) => r.version).slice(0, 3)).toEqual(["v0.42.0", "v0.41.1", "v0.41.0"]);
  });
});

describe("parseReleaseIndex: supportEndsOn", () => {
  it("reads an absent supportEndsOn (a 0.x line) as null", () => {
    const index = parseReleaseIndex(fixture())!;
    expect(index.lines.every((l) => l.supportEndsOn === null)).toBe(true);
  });

  it("reads an explicit null as null and a real date as itself", () => {
    const index = parseReleaseIndex(
      mutated((i) => {
        i.lines[0]!.supportEndsOn = null;
        i.lines[1]!.supportEndsOn = "2027-01-17";
      }),
    )!;
    expect(index.lines[0]!.supportEndsOn).toBeNull();
    expect(index.lines[1]!.supportEndsOn).toBe("2027-01-17");
  });

  it.each(["2027-02-30", "soon", "", 20270117, true, {}])("refuses a supportEndsOn of %j", (bad) => {
    expect(
      parseReleaseIndex(
        mutated((i) => {
          i.lines[1]!.supportEndsOn = bad;
        }),
      ),
    ).toBeNull();
  });
});

describe("parseReleaseIndex: advisories and kinds", () => {
  it("reads advisory ids on a security release", () => {
    const index = parseReleaseIndex(
      mutated((i) => {
        i.releases[0]!.kind = "security";
        i.releases[0]!.advisories = ["CVE-2026-12345", "GHSA-abcd-2345-fghj", "OPSYBOTS-2026-001"];
      }),
    );
    expect(index!.releases[0]!.advisories).toEqual(["CVE-2026-12345", "GHSA-abcd-2345-fghj", "OPSYBOTS-2026-001"]);
  });

  it.each(["feature", "security", "maintenance"])("accepts the kind %s", (kind) => {
    expect(
      parseReleaseIndex(
        mutated((i) => {
          i.releases[0]!.kind = kind;
        }),
      ),
    ).not.toBeNull();
  });

  it.each([
    ["not an array", "CVE-2026-12345"],
    ["a non-string entry", [1]],
    ["an entry with markup", ["<script>alert(1)</script>"]],
    ["an empty entry", [""]],
    ["an over-long entry", ["A".repeat(65)]],
  ])("refuses advisories that are %s", (_name, advisories) => {
    expect(
      parseReleaseIndex(
        mutated((i) => {
          i.releases[0]!.advisories = advisories;
        }),
      ),
    ).toBeNull();
  });
});

describe("parseReleaseIndex: refusal returns null for the WHOLE index", () => {
  it.each([null, undefined, 1, "index", [], true])("refuses %j", (bad) => {
    expect(parseReleaseIndex(bad)).toBeNull();
  });

  it("refuses schema 2 and a missing schema", () => {
    expect(parseReleaseIndex(mutated((i) => (i.schema = 2)))).toBeNull();
    expect(parseReleaseIndex(mutated((i) => (i.schema = "1")))).toBeNull();
    expect(parseReleaseIndex(mutated((i) => delete i.schema))).toBeNull();
  });

  it("refuses a bad updatedAt", () => {
    expect(parseReleaseIndex(mutated((i) => (i.updatedAt = "yesterday")))).toBeNull();
    expect(parseReleaseIndex(mutated((i) => delete i.updatedAt))).toBeNull();
  });

  it("refuses lines or releases that are not arrays", () => {
    expect(parseReleaseIndex(mutated((i) => (i.lines = {} as never)))).toBeNull();
    expect(parseReleaseIndex(mutated((i) => (i.releases = "v0.42.0" as never)))).toBeNull();
  });

  it("refuses a release whose line is not the line of its version", () => {
    expect(
      parseReleaseIndex(
        mutated((i) => {
          i.releases[0]!.line = "0.41";
        }),
      ),
    ).toBeNull();
  });

  it("refuses a release whose line is absent from lines", () => {
    expect(
      parseReleaseIndex(
        mutated((i) => {
          i.lines.splice(0, 1);
        }),
      ),
    ).toBeNull();
  });

  it("refuses a duplicate version", () => {
    expect(
      parseReleaseIndex(
        mutated((i) => {
          i.releases.push({ ...i.releases[0]! });
        }),
      ),
    ).toBeNull();
  });

  it("refuses a duplicate line", () => {
    expect(
      parseReleaseIndex(
        mutated((i) => {
          i.lines.push({ ...i.lines[0]! });
        }),
      ),
    ).toBeNull();
  });

  it("refuses an unknown kind", () => {
    expect(
      parseReleaseIndex(
        mutated((i) => {
          i.releases[0]!.kind = "hotfix";
        }),
      ),
    ).toBeNull();
  });

  const GOOD_LINE = { line: "0.35", firstReleasedOn: "2026-10-01", latest: "v0.35.0" };
  const GOOD_RELEASE = {
    version: "v0.35.0",
    line: "0.35",
    releasedOn: "2026-10-01",
    kind: "feature",
    advisories: [],
  };

  it("reads the same index when every entry is well formed (the control for the next two tests)", () => {
    const index = parseReleaseIndex(
      mutated((i) => {
        i.lines.splice(3, 0, { ...GOOD_LINE });
        i.releases.splice(3, 0, { ...GOOD_RELEASE });
      }),
    );
    expect(index).not.toBeNull();
    expect(index!.releases).toHaveLength(8);
    expect(index!.lines).toHaveLength(8);
  });

  it.each([
    ["a version missing its patch", { ...GOOD_RELEASE, version: "v0.35" }],
    ["a date that is not on the calendar", { ...GOOD_RELEASE, releasedOn: "2026-13-01" }],
    ["a canary's suffixed version", { ...GOOD_RELEASE, version: "v0.35.0-main.abc1234" }],
    ["a missing advisories list", { ...GOOD_RELEASE, advisories: undefined }],
    ["a bare string", "v0.35.0"],
    ["null", null],
  ])("refuses ONE malformed release (%s) among valid ones, never a partial index", (_name, bad) => {
    const index = mutated((i) => {
      i.lines.splice(3, 0, { ...GOOD_LINE });
      i.releases.splice(3, 0, bad as never);
    });
    expect(parseReleaseIndex(index)).toBeNull();
  });

  it.each([
    ["a date that is not on the calendar", { ...GOOD_LINE, firstReleasedOn: "2026-10-32" }],
    ["a latest that is not a version", { ...GOOD_LINE, latest: "latest" }],
    ["a missing latest", { ...GOOD_LINE, latest: undefined }],
    ["a line spelled X.Y.Z", { ...GOOD_LINE, line: "0.35.0" }],
    ["a line with a leading zero", { ...GOOD_LINE, line: "00.35" }],
  ])("refuses ONE malformed line (%s) among valid ones", (_name, bad) => {
    const index = mutated((i) => {
      i.lines.splice(3, 0, bad as never);
    });
    expect(parseReleaseIndex(index)).toBeNull();
  });

  it("refuses a line whose latest belongs to another line", () => {
    expect(
      parseReleaseIndex(
        mutated((i) => {
          i.lines[0]!.latest = "v0.41.0";
        }),
      ),
    ).toBeNull();
  });

  it("refuses a version spelled in a form other than vX.Y.Z", () => {
    for (const version of ["0.42.0", "v0.42", "v00.42.0", "v0.42.0-rc.1", " v0.42.0", "V0.42.0"]) {
      expect(
        parseReleaseIndex(
          mutated((i) => {
            i.releases[0]!.version = version;
          }),
        ),
      ).toBeNull();
    }
  });
});

describe("parseReleaseIndex: forward compatibility", () => {
  it("ignores a line's lts, which the writer keeps for the dashboards before v2.0.0", () => {
    for (const lts of [true, false, undefined, "no"]) {
      const index = parseReleaseIndex(mutated((i) => Object.assign(i.lines[0]!, { lts })));
      expect(index, String(lts)).not.toBeNull();
      expect(index!.lines[0]).not.toHaveProperty("lts");
    }
  });

  it("ignores an unknown top-level key", () => {
    const index = parseReleaseIndex(mutated((i) => (i.futureField = { anything: [1, 2, 3] })));
    expect(index).not.toBeNull();
    expect(index!.releases).toHaveLength(7);
    expect(index).not.toHaveProperty("futureField");
  });

  it("ignores an unknown key on a line or a release", () => {
    const index = parseReleaseIndex(
      mutated((i) => {
        i.lines[0]!.notes = "x";
        i.releases[0]!.notesUrl = "https://example.invalid";
      }),
    )!;
    expect(index.lines[0]).not.toHaveProperty("notes");
    expect(index.releases[0]).not.toHaveProperty("notesUrl");
  });

  it("returns a value that shares nothing with its input", () => {
    const input = fixture();
    const index = parseReleaseIndex(input)!;
    index.releases[0]!.advisories.push("CVE-2026-99999");
    expect(parseReleaseIndex(input)!.releases[0]!.advisories).toEqual([]);
  });
});
