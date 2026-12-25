// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { roleNameFromArn } from "./lambda";

describe("roleNameFromArn", () => {
  it("extracts the role name from a role ARN", () => {
    expect(roleNameFromArn("arn:aws:iam::123456789012:role/acme-cost-watchdog")).toBe(
      "acme-cost-watchdog",
    );
  });
  it("handles a role under a path", () => {
    expect(roleNameFromArn("arn:aws:iam::123456789012:role/service-role/acme-x")).toBe("acme-x");
  });
  it("returns null for a missing or unparseable ARN", () => {
    for (const c of [undefined, "", "not-an-arn", "arn:aws:iam::123:role/"]) {
      expect(roleNameFromArn(c)).toBeNull();
    }
  });
});
