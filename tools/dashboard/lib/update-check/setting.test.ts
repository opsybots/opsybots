// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { updateChecksOn } from "./setting";

describe("updateChecksOn (the open-source v2.0.0 design, section 4)", () => {
  it("is on for the template's yes, and when nothing is set (a local run, or a template from before the setting)", () => {
    expect(updateChecksOn({ OPSYBOTS_CHECK_FOR_UPDATES: "yes" })).toBe(true);
    expect(updateChecksOn({})).toBe(true);
    expect(updateChecksOn({ OPSYBOTS_CHECK_FOR_UPDATES: "" })).toBe(true);
  });

  it("is off for the template's no, and for any other value, so a typo never sends a request", () => {
    for (const value of ["no", "No", "false", "0", "off", " yes"]) {
      expect(updateChecksOn({ OPSYBOTS_CHECK_FOR_UPDATES: value }), value).toBe(false);
    }
  });
});
