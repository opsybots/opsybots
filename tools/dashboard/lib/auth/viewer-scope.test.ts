// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { SYSTEM_SCOPE, scopeAllows, isEmptyScope, type ViewerScope } from "./viewer-scope";

describe("scopeAllows", () => {
  it("allows any account under an unscoped viewer", () => {
    expect(scopeAllows({ kind: "all" }, "111111111111")).toBe(true);
  });

  it("allows a listed account", () => {
    const scope: ViewerScope = { kind: "accounts", accountIds: ["111111111111"] };
    expect(scopeAllows(scope, "111111111111")).toBe(true);
  });

  it("refuses an unlisted account", () => {
    const scope: ViewerScope = { kind: "accounts", accountIds: ["111111111111"] };
    expect(scopeAllows(scope, "222222222222")).toBe(false);
  });

  // The state account-disconnect can produce on its own. It must mean "nothing",
  // never "everything"; see spec D3.
  it("refuses every account when the allowlist is empty", () => {
    expect(scopeAllows({ kind: "accounts", accountIds: [] }, "111111111111")).toBe(false);
  });
});

describe("isEmptyScope", () => {
  it("is false for an unscoped viewer", () => {
    expect(isEmptyScope({ kind: "all" })).toBe(false);
  });

  it("is true only for a scoped viewer with no accounts", () => {
    expect(isEmptyScope({ kind: "accounts", accountIds: [] })).toBe(true);
    expect(isEmptyScope({ kind: "accounts", accountIds: ["1"] })).toBe(false);
  });
});

describe("SYSTEM_SCOPE", () => {
  it("is unscoped, so background jobs see the whole fleet", () => {
    expect(SYSTEM_SCOPE).toEqual({ kind: "all" });
  });
});
