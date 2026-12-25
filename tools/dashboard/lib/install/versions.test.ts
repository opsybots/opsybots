// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { compareRelease, lineOf, parseRelease } from "./versions";

function v(text: string) {
  const r = parseRelease(text);
  if (!r) throw new Error(`not a version: ${text}`);
  return r;
}

describe("parseRelease", () => {
  it.each(["v0.37.0", "v1.10.0", "v10.2.30", "v0.38.0-main.abc1234"])("reads %s", (t) => {
    expect(parseRelease(t)).not.toBeNull();
  });
  it.each(["0.37.0", "v1.2", "v01.2.3", "v1.2.3-", "v1.2.3 ", " v1.2.3", "", "latest", "v1.2.3.4"])(
    "refuses %j",
    (t) => {
      expect(parseRelease(t)).toBeNull();
    },
  );
  it("refuses anything that is not a string", () => {
    expect(parseRelease(undefined)).toBeNull();
    expect(parseRelease(1)).toBeNull();
    expect(parseRelease({ major: 1 })).toBeNull();
  });
});

// Review Focus 4.
describe("compareRelease", () => {
  it("orders by number across a digit boundary, never as text", () => {
    expect(compareRelease(v("v1.10.0"), v("v1.9.0"))).toBeGreaterThan(0);
    expect(compareRelease(v("v1.9.0"), v("v1.10.0"))).toBeLessThan(0);
    expect(compareRelease(v("v0.37.10"), v("v0.37.9"))).toBeGreaterThan(0);
    expect(compareRelease(v("v2.0.0"), v("v1.99.99"))).toBeGreaterThan(0);
    expect(compareRelease(v("v1.0.3"), v("v1.0.3"))).toBe(0);
  });
  it("ignores a suffix for ordering", () => {
    expect(compareRelease(v("v0.38.0-main.abc1234"), v("v0.38.0"))).toBe(0);
    expect(compareRelease(v("v0.38.0-main.abc1234"), v("v0.37.9"))).toBeGreaterThan(0);
    expect(compareRelease(v("v0.37.0-main.fff0000"), v("v0.38.0"))).toBeLessThan(0);
  });
});

describe("lineOf", () => {
  it("is major.minor", () => {
    expect(lineOf(v("v1.10.3"))).toBe("1.10");
    expect(lineOf(v("v0.38.0-main.abc1234"))).toBe("0.38");
  });
});
