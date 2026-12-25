// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { buildGettingStarted, type GettingStartedInput } from "./getting-started";

function input(over: Partial<GettingStartedInput> = {}): GettingStartedInput {
  return { role: "admin", accountCount: 1, hasRuns: true, ...over };
}

describe("buildGettingStarted stage derivation", () => {
  it("is null once connected and scanning (the card stops rendering)", () => {
    expect(buildGettingStarted(input())).toBeNull();
  });

  it("is connect with no accounts", () => {
    const v = buildGettingStarted(input({ accountCount: 0, hasRuns: false }));
    expect(v?.stage).toBe("connect");
  });

  it("is first-scan once an account exists but no runs have landed", () => {
    // Note this covers the pending-account case too. This core receives a COUNT, so
    // it cannot tell pending from active and does not need to: whether pending rows
    // count is decided at the call site by using countActiveOrPending. Resist adding
    // a separate "pending" test here; it would be this exact test with a new name.
    const v = buildGettingStarted(input({ accountCount: 1, hasRuns: false }));
    expect(v?.stage).toBe("first-scan");
  });
});

describe("buildGettingStarted steps", () => {
  it("is connect with exactly two steps and no accounts yet", () => {
    const v = buildGettingStarted(input({ accountCount: 0, hasRuns: false }));
    expect(v?.stage).toBe("connect");
    expect(v?.steps).toEqual([
      {
        key: "connect",
        label: "Connect your AWS account",
        href: "/accounts/connect",
        state: "current",
      },
      { key: "first-scan", label: "First scan lands", href: null, state: "todo" },
    ]);
  });

  it("marks the connect step done and the first scan current once an account exists", () => {
    const v = buildGettingStarted(input({ accountCount: 1, hasRuns: false }));
    expect(v?.steps.map((s) => s.state)).toEqual(["done", "current"]);
  });

  it("gives first-scan no link, since it is a wait and not an action", () => {
    const v = buildGettingStarted(input({ accountCount: 0, hasRuns: false }));
    expect(v?.steps.find((s) => s.key === "first-scan")?.href).toBeNull();
    expect(v?.steps.find((s) => s.key === "connect")?.href).toBe("/accounts/connect");
  });
});

describe("buildGettingStarted connect step is admin-gated", () => {
  // /accounts/connect refuses everyone but an admin, so the connect step's href
  // must follow the caller's role or it dead-ends a non-admin who has no other
  // control (the Manage nav is hidden from non-admins too).
  it("gives an admin the connect href while nothing is connected", () => {
    const v = buildGettingStarted(
      input({ role: "admin", accountCount: 0, hasRuns: false }),
    );
    expect(v?.steps.find((s) => s.key === "connect")?.href).toBe("/accounts/connect");
  });

  it("gives an editor no connect href, so the card never dead-ends them", () => {
    const v = buildGettingStarted(
      input({ role: "editor", accountCount: 0, hasRuns: false }),
    );
    expect(v?.steps.find((s) => s.key === "connect")?.href).toBeNull();
  });

  it("gives a viewer no connect href either", () => {
    const v = buildGettingStarted(
      input({ role: "viewer", accountCount: 0, hasRuns: false }),
    );
    expect(v?.steps.find((s) => s.key === "connect")?.href).toBeNull();
  });

  it("leaves the first-scan href alone for a non-admin", () => {
    // Only the connect step is role-gated: first-scan was never a link to begin with.
    const v = buildGettingStarted(
      input({ role: "viewer", accountCount: 0, hasRuns: false }),
    );
    expect(v?.steps.find((s) => s.key === "first-scan")?.href).toBeNull();
  });

  it("carries the role signal an editor/viewer needs for the non-admin headline copy", () => {
    // components/getting-started.tsx's headline() picks the non-admin copy for the
    // connect stage by checking whether the connect step has an href at all; this
    // pins that the pure core actually produces a null href at the connect stage
    // for a non-admin, which is the only signal that path relies on.
    const editor = buildGettingStarted(
      input({ role: "editor", accountCount: 0, hasRuns: false }),
    );
    const viewer = buildGettingStarted(
      input({ role: "viewer", accountCount: 0, hasRuns: false }),
    );
    expect(editor?.stage).toBe("connect");
    expect(editor?.steps.find((s) => s.key === "connect")?.href).toBeNull();
    expect(viewer?.stage).toBe("connect");
    expect(viewer?.steps.find((s) => s.key === "connect")?.href).toBeNull();
  });
});
