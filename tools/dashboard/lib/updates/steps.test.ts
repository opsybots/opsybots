// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import type { StoredAccountVersion } from "./account-versions";
import type { UpdatePlan } from "./plan";
import type { DashboardStackState } from "./stack-status";
import { updateSteps } from "./steps";

const RUNNING = "v0.43.0";
const STABLE: DashboardStackState = { status: "stable" };

/** A plan that offers `version` as the update (the dashboard is behind it). */
function planTo(version: string): UpdatePlan {
  const line = version.slice(1).split(".").slice(0, 2).join(".");
  return {
    target: { version, line, kind: "feature" },
    security: false,
  };
}

/** A plan with nothing to offer: the dashboard is current. */
const NO_TARGET: UpdatePlan = { target: null, security: false };

/** A connected account as the page lists it. `id` is the row id, `accountId` the 12-digit AWS id. */
type AccountOverrides = Partial<{ id: string; label: string; region: string; stackName: string | null; managedByStack: string | null }>;

function account(accountId: string, over: AccountOverrides = {}) {
  return {
    id: over.id ?? `row-${accountId}`,
    accountId,
    label: over.label ?? `Account ${accountId}`,
    region: over.region ?? "us-east-1",
    stackName: over.stackName === undefined ? "opsybots-onboarding" : over.stackName,
    managedByStack: over.managedByStack ?? null,
  };
}

/** A stored entry, keyed (as the repo keys it) on the AWS account id. */
function stored(accountId: string, lowest: string): StoredAccountVersion {
  return {
    connectedAccountId: accountId,
    awsAccountId: accountId,
    lowest,
    readAt: "2026-10-19T10:00:00.000Z",
  };
}

const A = "111111111111";
const B = "222222222222";
const C = "333333333333";

function run(over: Partial<Parameters<typeof updateSteps>[0]> = {}) {
  return updateSteps({
    running: RUNNING,
    plan: NO_TARGET,
    stack: STABLE,
    accounts: [],
    versions: [],
    ...over,
  });
}

describe("updateSteps: the dashboard step", () => {
  it("is done, with no target and no failure, when the plan has no target", () => {
    const { steps, active } = run();
    expect(steps).toEqual([{ kind: "dashboard", state: "done", target: null, failure: null, nestedStackId: null, includesAgents: false }]);
    expect(active).toBe(false);
  });

  it("is done when there is no plan at all (no index yet, a development build, an unreadable account id)", () => {
    const { steps } = run({ plan: null });
    expect(steps[0]).toEqual({ kind: "dashboard", state: "done", target: null, failure: null, nestedStackId: null, includesAgents: false });
  });

  it("stays done whatever the stack says when there is nothing to update to", () => {
    for (const stack of [
      { status: "in-progress" },
      { status: "rolled-back", reason: "boom", nestedStackId: null },
      { status: "rollback-failed" },
      { status: "unknown" },
    ] as DashboardStackState[]) {
      expect(run({ plan: NO_TARGET, stack }).steps[0]).toEqual({
        kind: "dashboard",
        state: "done",
        target: null,
        failure: null,
        nestedStackId: null,
        includesAgents: false,
      });
    }
  });

  it("is todo, with the target version, when a target exists and the stack is stable", () => {
    const { steps, active } = run({ plan: planTo("v0.44.0"), stack: STABLE });
    expect(steps[0]).toEqual({ kind: "dashboard", state: "todo", target: "v0.44.0", failure: null, nestedStackId: null, includesAgents: false });
    expect(active).toBe(true);
  });

  it("is todo, never done, when the stack's status could not be read", () => {
    expect(run({ plan: planTo("v0.44.0"), stack: { status: "unknown" } }).steps[0]).toMatchObject({
      state: "todo",
      target: "v0.44.0",
    });
  });

  it("is in-progress while AWS is updating the stack", () => {
    expect(run({ plan: planTo("v0.44.0"), stack: { status: "in-progress" } }).steps[0]).toEqual({
      kind: "dashboard",
      state: "in-progress",
      target: "v0.44.0",
      failure: null,
      nestedStackId: null,
      includesAgents: false,
    });
  });

  it("is failed, carrying the reason, after a rolled-back update", () => {
    const reason = "The update was refused. Nothing was changed.";
    expect(run({ plan: planTo("v0.44.0"), stack: { status: "rolled-back", reason, nestedStackId: null } }).steps[0]).toEqual({
      kind: "dashboard",
      state: "failed",
      target: "v0.44.0",
      failure: reason,
      nestedStackId: null,
      includesAgents: false,
    });
  });

  it("is failed with no reason when the rollback has none to give", () => {
    expect(run({ plan: planTo("v0.44.0"), stack: { status: "rolled-back", reason: null, nestedStackId: null } }).steps[0]).toMatchObject({
      state: "failed",
      failure: null,
      nestedStackId: null,
      includesAgents: false,
    });
  });

  it("is failed with no reason when the rollback itself failed", () => {
    expect(run({ plan: planTo("v0.44.0"), stack: { status: "rollback-failed" } }).steps[0]).toEqual({
      kind: "dashboard",
      state: "failed",
      target: "v0.44.0",
      failure: null,
      nestedStackId: null,
      includesAgents: false,
    });
  });
});

describe("updateSteps: an account's step", () => {
  it("carries the account's identity, and the AWS account id in both id fields", () => {
    const { steps } = run({
      accounts: [account(A, { id: "row-1", label: "Production", region: "eu-west-1", stackName: "ops-stack" })],
      versions: [stored(A, "v0.42.0")],
    });
    expect(steps[1]).toEqual({
      kind: "account",
      connectedAccountId: A,
      awsAccountId: A,
      label: "Production",
      region: "eu-west-1",
      stackName: "ops-stack",
      state: "todo",
      from: "v0.42.0",
    });
  });

  it("keeps a null stack name", () => {
    const { steps } = run({ accounts: [account(A, { stackName: null })], versions: [stored(A, "v0.42.0")] });
    expect(steps[1]).toMatchObject({ kind: "account", stackName: null });
  });

  it("lists the dashboard first, then every account in the order given", () => {
    const { steps } = run({
      accounts: [account(B), account(A), account(C)],
      versions: [stored(A, RUNNING), stored(B, RUNNING), stored(C, RUNNING)],
    });
    expect(steps.map((s) => s.kind)).toEqual(["dashboard", "account", "account", "account"]);
    expect(steps.slice(1).map((s) => (s.kind === "account" ? s.awsAccountId : ""))).toEqual([B, A, C]);
  });

  it("is unknown, with no from, when it has no stored entry", () => {
    const { steps, accountsLeft } = run({ accounts: [account(A)], versions: [] });
    expect(steps[1]).toMatchObject({ state: "unknown", from: null });
    expect(accountsLeft).toBe(0);
  });

  it("is unknown for every account when nothing has been stored yet (versions null)", () => {
    const { steps, accountsLeft, active } = run({
      accounts: [account(A), account(B)],
      versions: null,
    });
    expect(steps.slice(1).map((s) => s.state)).toEqual(["unknown", "unknown"]);
    expect(accountsLeft).toBe(0);
    expect(active).toBe(false);
  });

  it("is unknown when the stored lowest is unknown", () => {
    const { steps } = run({ accounts: [account(A)], versions: [stored(A, "unknown")] });
    expect(steps[1]).toMatchObject({ state: "unknown", from: null });
  });

  it("is unknown, never done, when the stored lowest is not a product version", () => {
    const { steps } = run({ accounts: [account(A)], versions: [stored(A, "git-1a2b3c4")] });
    expect(steps[1]).toMatchObject({ state: "unknown", from: null });
  });

  it("is done when the account has no agent stack at all", () => {
    const { steps, accountsLeft } = run({ accounts: [account(A)], versions: [stored(A, "none")] });
    expect(steps[1]).toMatchObject({ state: "done", from: null });
    expect(accountsLeft).toBe(0);
  });

  it("is done when its lowest version equals the running version", () => {
    expect(run({ accounts: [account(A)], versions: [stored(A, RUNNING)] }).steps[1]).toMatchObject({
      state: "done",
      from: RUNNING,
    });
  });

  it("is done when its lowest version is above the running version", () => {
    expect(run({ accounts: [account(A)], versions: [stored(A, "v0.44.0")] }).steps[1]).toMatchObject({
      state: "done",
      from: "v0.44.0",
    });
  });

  it("compares versions as numbers, never as text", () => {
    const { steps } = run({ running: "v0.9.0", accounts: [account(A)], versions: [stored(A, "v0.10.0")] });
    expect(steps[1]).toMatchObject({ state: "done" });
    const behind = run({ running: "v0.10.0", accounts: [account(A)], versions: [stored(A, "v0.9.0")] });
    expect(behind.steps[1]).toMatchObject({ state: "todo" });
  });

  it("ignores a -main.<sha> suffix on either side", () => {
    expect(run({ accounts: [account(A)], versions: [stored(A, "v0.43.0-main.abc1234")] }).steps[1]).toMatchObject({
      state: "done",
      from: "v0.43.0-main.abc1234",
    });
    expect(
      run({ running: "v0.43.0-main.abc1234", accounts: [account(A)], versions: [stored(A, "v0.43.0")] }).steps[1],
    ).toMatchObject({ state: "done" });
  });

  it("is todo when behind and the dashboard step is done", () => {
    const { steps, accountsLeft } = run({ accounts: [account(A)], versions: [stored(A, "v0.42.0")] });
    expect(steps[0]).toMatchObject({ state: "done" });
    expect(steps[1]).toMatchObject({ state: "todo", from: "v0.42.0" });
    expect(accountsLeft).toBe(1);
  });

  it("is waiting when behind and the dashboard step is todo", () => {
    const { steps, accountsLeft } = run({
      plan: planTo("v0.44.0"),
      accounts: [account(A)],
      versions: [stored(A, "v0.42.0")],
    });
    expect(steps[1]).toMatchObject({ state: "waiting", from: "v0.42.0" });
    expect(accountsLeft).toBe(1);
  });

  it("is waiting when behind and the dashboard step is in progress", () => {
    const { steps } = run({
      plan: planTo("v0.44.0"),
      stack: { status: "in-progress" },
      accounts: [account(A)],
      versions: [stored(A, "v0.42.0")],
    });
    expect(steps[1]).toMatchObject({ state: "waiting" });
  });

  it("is waiting when behind and the dashboard step failed", () => {
    const failures: DashboardStackState[] = [{ status: "rolled-back", reason: "boom", nestedStackId: null }, { status: "rollback-failed" }];
    for (const stack of failures) {
      const { steps } = run({
        plan: planTo("v0.44.0"),
        stack,
        accounts: [account(A)],
        versions: [stored(A, "v0.42.0")],
      });
      expect(steps[1]).toMatchObject({ state: "waiting" });
    }
  });

  it("is waiting, not done, at the running version while the dashboard step is todo (nothing is ticked, then un-ticked)", () => {
    const { steps, accountsLeft } = run({
      plan: planTo("v0.44.0"),
      accounts: [account(A)],
      versions: [stored(A, RUNNING)],
    });
    expect(steps[1]).toMatchObject({ state: "waiting", from: RUNNING });
    expect(accountsLeft).toBe(1);
  });

  it("is waiting whatever its version while the dashboard step is not done, even above the running version", () => {
    const stacks: DashboardStackState[] = [
      { status: "stable" },
      { status: "unknown" },
      { status: "in-progress" },
      { status: "rolled-back", reason: "boom", nestedStackId: null },
      { status: "rollback-failed" },
    ];
    for (const stack of stacks) {
      for (const lowest of ["v0.41.0", RUNNING, "v0.43.0-main.abc1234", "v0.44.0", "v0.45.0"]) {
        const { steps } = run({ plan: planTo("v0.44.0"), stack, accounts: [account(A)], versions: [stored(A, lowest)] });
        expect(steps[1]).toMatchObject({ state: "waiting", from: lowest });
      }
    }
  });

  it("keeps no agent stack as done and an unreadable account as unknown while the dashboard step is not done", () => {
    const { steps, accountsLeft } = run({
      plan: planTo("v0.44.0"),
      accounts: [account(A), account(B), account(C), account("444444444444")],
      versions: [stored(A, "none"), stored(B, "unknown"), stored(C, "git-1a2b3c4")],
    });
    expect(steps.slice(1).map((s) => s.state)).toEqual(["done", "unknown", "unknown", "unknown"]);
    expect(accountsLeft).toBe(0);
  });

  it("settles to done and todo once the dashboard step is done", () => {
    const { steps, accountsLeft } = run({
      plan: NO_TARGET,
      accounts: [account(A), account(B), account(C)],
      versions: [stored(A, RUNNING), stored(B, "v0.44.0"), stored(C, "v0.42.0")],
    });
    expect(steps.slice(1).map((s) => s.state)).toEqual(["done", "done", "todo"]);
    expect(accountsLeft).toBe(1);
  });

  it("reads an entry stored by an older dashboard (v0.42.0) as todo once running is v0.43.0", () => {
    const { steps, accountsLeft } = run({
      running: "v0.43.0",
      plan: NO_TARGET,
      accounts: [account(A)],
      versions: [stored(A, "v0.42.0")],
    });
    expect(steps[1]).toMatchObject({ state: "todo", from: "v0.42.0" });
    expect(accountsLeft).toBe(1);
  });

  it("compares against the running version when there is no plan", () => {
    const { steps } = run({
      plan: null,
      accounts: [account(A), account(B)],
      versions: [stored(A, "v0.42.0"), stored(B, RUNNING)],
    });
    expect(steps[0]).toMatchObject({ state: "done", target: null });
    expect(steps.slice(1).map((s) => s.state)).toEqual(["todo", "done"]);
  });

  it("cannot compare against a running version that is not a product version, so a version reads unknown", () => {
    const { steps, accountsLeft } = run({
      running: "git-1a2b3c4",
      plan: null,
      accounts: [account(A), account(B)],
      versions: [stored(A, "v0.42.0"), stored(B, "none")],
    });
    expect(steps[1]).toMatchObject({ state: "unknown", from: null });
    expect(steps[2]).toMatchObject({ state: "done" });
    expect(accountsLeft).toBe(0);
  });
});

describe("updateSteps: matching stored entries to accounts (Review Focus 5)", () => {
  it("matches an entry on the AWS account id, not on the row id", () => {
    const { steps } = run({
      accounts: [account(A, { id: "11111111-aaaa-bbbb-cccc-111111111111" })],
      versions: [
        { connectedAccountId: "something-else", awsAccountId: A, lowest: "v0.42.0", readAt: "2026-10-19T10:00:00.000Z" },
      ],
    });
    expect(steps[1]).toMatchObject({ connectedAccountId: A, state: "todo", from: "v0.42.0" });
  });

  it("ignores a stored entry for an account that has since been removed", () => {
    const { steps, accountsLeft } = run({
      accounts: [account(A)],
      versions: [stored(A, RUNNING), stored(B, "v0.40.0")],
    });
    expect(steps).toHaveLength(2);
    expect(steps[1]).toMatchObject({ awsAccountId: A, state: "done" });
    expect(accountsLeft).toBe(0);
  });

  it("reads a newly connected account with no entry as unknown, counted in neither accountsLeft nor done", () => {
    const { steps, accountsLeft, active } = run({
      accounts: [account(A), account(C)],
      versions: [stored(A, RUNNING)],
    });
    expect(steps[1]).toMatchObject({ awsAccountId: A, state: "done" });
    expect(steps[2]).toMatchObject({ awsAccountId: C, state: "unknown", from: null });
    expect(accountsLeft).toBe(0);
    expect(active).toBe(false);
  });
});

describe("updateSteps: accountsLeft and active", () => {
  it("counts known-below accounts only", () => {
    const { accountsLeft } = run({
      accounts: [account(A), account(B), account(C), account("444444444444"), account("555555555555")],
      versions: [
        stored(A, "v0.42.0"), // behind
        stored(B, "unknown"), // not counted
        stored(C, RUNNING), // done
        stored("444444444444", "none"), // done
        // 555555555555: no entry, unknown
      ],
    });
    expect(accountsLeft).toBe(1);
  });

  it("counts a waiting account as left", () => {
    const { accountsLeft } = run({
      plan: planTo("v0.44.0"),
      accounts: [account(A), account(B)],
      versions: [stored(A, "v0.42.0"), stored(B, "v0.41.0")],
    });
    expect(accountsLeft).toBe(2);
  });

  it("is active while the dashboard step is not done, even with no account known", () => {
    const { active, accountsLeft } = run({
      plan: planTo("v0.44.0"),
      accounts: [account(A)],
      versions: [],
    });
    expect(accountsLeft).toBe(0);
    expect(active).toBe(true);
  });

  it("counts an account at the running version as left while the dashboard step is not done", () => {
    const { active, accountsLeft } = run({
      plan: planTo("v0.44.0"),
      accounts: [account(A)],
      versions: [stored(A, RUNNING)],
    });
    expect(accountsLeft).toBe(1);
    expect(active).toBe(true);
  });

  it("counts waiting and todo accounts together, and nothing else, while the dashboard step is not done", () => {
    const { accountsLeft } = run({
      plan: planTo("v0.44.0"),
      accounts: [account(A), account(B), account(C), account("444444444444"), account("555555555555")],
      versions: [
        stored(A, "v0.42.0"), // waiting
        stored(B, RUNNING), // waiting
        stored(C, "unknown"), // not counted
        stored("444444444444", "none"), // done, not counted
        // 555555555555: no entry, unknown, not counted
      ],
    });
    expect(accountsLeft).toBe(2);
  });

  it("is active while the dashboard is done but an account is behind", () => {
    const { active } = run({ accounts: [account(A)], versions: [stored(A, "v0.42.0")] });
    expect(active).toBe(true);
  });

  it("is not active when the dashboard is done and no account is known to be behind", () => {
    const { active } = run({
      accounts: [account(A), account(B), account(C)],
      versions: [stored(A, RUNNING), stored(B, "unknown"), stored(C, "none")],
    });
    expect(active).toBe(false);
  });
});

describe("updateSteps: the dashboard's own, stack-managed account", () => {
  const MANAGED = "arn:aws:cloudformation:us-east-1:111111111111:stack/opsybots-dashboard/6f0a1c20";

  it("a managed account is no step of its own and step 1 includes the agents", () => {
    const { steps } = run({
      plan: planTo("v0.44.0"),
      accounts: [account(A, { managedByStack: MANAGED })],
      versions: [stored(A, "v0.43.0")],
    });
    expect(steps).toHaveLength(1);
    expect(steps[0]).toMatchObject({ kind: "dashboard", includesAgents: true });
  });

  it("a managed account behind the version is not counted as left", () => {
    const out = run({
      accounts: [account(A, { managedByStack: MANAGED })],
      versions: [stored(A, "v0.40.0")],
    });
    expect(out.accountsLeft).toBe(0);
    expect(out.active).toBe(false);
  });

  it("two accounts, one managed: one account step", () => {
    const { steps, accountsLeft } = run({
      accounts: [account(A, { managedByStack: MANAGED }), account(B)],
      versions: [stored(A, "v0.40.0"), stored(B, "v0.40.0")],
    });
    expect(steps.map((s) => s.kind)).toEqual(["dashboard", "account"]);
    expect(steps[0]).toMatchObject({ includesAgents: true });
    expect(accountsLeft).toBe(1);
  });

  it("step 1 does not include agents when no account is managed", () => {
    expect(run({ accounts: [account(A)] }).steps[0]).toMatchObject({ includesAgents: false });
  });
});
