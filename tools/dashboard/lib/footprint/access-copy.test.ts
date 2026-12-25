// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { ACCESS_COPY } from "./access-copy";
import { TEMPLATE_ROLES } from "./template.generated";

describe("ACCESS_COPY", () => {
  it("covers exactly the roles the template declares, in both directions", () => {
    // Bidirectional, in the shape of AUDIT_COVERAGE: a new role with no copy fails, and copy for
    // a role that no longer exists fails too. Without the second direction, a deleted role
    // leaves prose on the page describing access nobody has.
    const declared = TEMPLATE_ROLES.map((r) => r.logicalId).sort();
    expect(Object.keys(ACCESS_COPY).sort()).toEqual(declared);
  });

  it("says something concrete for every role", () => {
    for (const [id, copy] of Object.entries(ACCESS_COPY)) {
      expect(copy.claim.length, `${id} claim`).toBeGreaterThan(20);
      expect(copy.limit.length, `${id} limit`).toBeGreaterThan(20);
    }
  });

  it("carries no issue references, which mean nothing to the customer reading them", () => {
    // This copy is rendered verbatim on a customer-facing page. "(#397)" was shipped in
    // EmptyBucketRole's limit sentence: a pointer into a private issue tracker, on the page whose
    // whole job is explaining ourselves in plain English.
    for (const [id, copy] of Object.entries(ACCESS_COPY)) {
      expect(copy.claim, `${id} claim`).not.toMatch(/#\d+/);
      expect(copy.limit, `${id} limit`).not.toMatch(/#\d+/);
    }
  });

  it("uses no em dashes, per the house copy rule", () => {
    for (const [id, copy] of Object.entries(ACCESS_COPY)) {
      expect(copy.claim, `${id} claim`).not.toContain("—");
      expect(copy.limit, `${id} limit`).not.toContain("—");
    }
  });
});
