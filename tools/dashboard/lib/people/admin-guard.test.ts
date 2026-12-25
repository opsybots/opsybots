// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { wouldOrphanAdmins } from "./admin-guard";

describe("wouldOrphanAdmins", () => {
  it("blocks removing/demoting the last admin", () => {
    expect(wouldOrphanAdmins({ adminCount: 1, targetIsAdmin: true, staysAdmin: false })).toBe(true);
  });
  it("allows when another admin remains", () => {
    expect(wouldOrphanAdmins({ adminCount: 2, targetIsAdmin: true, staysAdmin: false })).toBe(false);
  });
  it("allows changes that keep the target an admin", () => {
    expect(wouldOrphanAdmins({ adminCount: 1, targetIsAdmin: true, staysAdmin: true })).toBe(false);
  });
  it("ignores non-admin targets", () => {
    expect(wouldOrphanAdmins({ adminCount: 1, targetIsAdmin: false, staysAdmin: false })).toBe(false);
  });
});
