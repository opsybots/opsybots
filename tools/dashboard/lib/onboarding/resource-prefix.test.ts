// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { OnboardingInput } from "./input";
import { defaultResourcePrefix, prefixGiven, withDefaultPrefix } from "./resource-prefix";

describe("the connection prefix default (install package spec 4.13, finding 1)", () => {
  it("is opsybots-<account id>, so every findings bucket name is unique", () => {
    expect(defaultResourcePrefix("123456789012")).toBe("opsybots-123456789012");
  });

  it("fits every name it makes inside AWS's limits, and the wizard's own rule", () => {
    const prefix = defaultResourcePrefix("123456789012");
    expect(`${prefix}-performance-scanner`.length).toBeLessThanOrEqual(64);
    expect(`${prefix}-agent-findings`.length).toBeLessThanOrEqual(63);
    expect(/^[a-z][a-z0-9-]{1,30}$/.test(prefix)).toBe(true);
  });

  it("fills only an EMPTY prefix, and keeps one the admin typed", () => {
    const base = { accountId: "123456789012", resourcePrefix: "" };
    expect(withDefaultPrefix(base)).toEqual({ ...base, resourcePrefix: "opsybots-123456789012" });
    expect(withDefaultPrefix({ ...base, resourcePrefix: "  " })).toEqual({ ...base, resourcePrefix: "opsybots-123456789012" });
    expect(withDefaultPrefix({ ...base, resourcePrefix: "acme" })).toEqual({ ...base, resourcePrefix: "acme" });
  });

  it("leaves input it cannot read for the schema to refuse", () => {
    expect(withDefaultPrefix(null)).toBeNull();
    expect(withDefaultPrefix({ resourcePrefix: "" })).toEqual({ resourcePrefix: "" });
    expect(OnboardingInput.safeParse(withDefaultPrefix({ accountId: "123", resourcePrefix: "" })).success).toBe(false);
  });

  // The connect action asks this on a resume, so it must agree with withDefaultPrefix about what
  // counts as empty: a whitespace-only prefix is one the default would replace.
  it("says whether the admin typed a prefix, by the rule the default fills on", () => {
    expect(prefixGiven({ accountId: "123456789012", resourcePrefix: "acme" })).toBe(true);
    expect(prefixGiven({ accountId: "123456789012", resourcePrefix: "" })).toBe(false);
    expect(prefixGiven({ accountId: "123456789012", resourcePrefix: "  " })).toBe(false);
    expect(prefixGiven({ accountId: "123456789012" })).toBe(false);
    expect(prefixGiven(null)).toBe(false);
  });
});
