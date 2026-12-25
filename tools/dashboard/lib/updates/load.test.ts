// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it, vi } from "vitest";
import { DescribeStackEventsCommand, DescribeStacksCommand } from "@aws-sdk/client-cloudformation";
import { OPS_EVENTS } from "@/lib/observability/ops-event";
import { ownStack } from "./dashboard-stack";
import type { ReleaseCheckRow } from "./release-check-repo";
import type { ReleaseIndex } from "./release-index";
import type { DashboardStackState } from "./stack-status";
import {
  DEFAULT_DASHBOARD_STACK,
  makeLoadUpdateNotice,
  makeLoadUpdatePlan,
  makeLoadUpdateView,
  withStackReadMarker,
  type LoadUpdateViewDeps,
  type UpdateAccount,
} from "./load";

/**
 * loadUpdateView (customer-edition check-in and updates spec 4.7, "The page: Settings > Updates"):
 * everything the page shows, read from the stored release_check row, the install's own AWS account, the web function's own stack variables and the active connected
 * accounts. Every source is a fake here, so each test names exactly what the page was given.
 */

const INSTALL_ACCOUNT = "123456789012";
const STACK_ID = "arn:aws:cloudformation:us-east-1:123456789012:stack/acme-dashboard/0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b";

/** Two 0.x lines, 0.42 running: 0.43 is the update. */
const INDEX: ReleaseIndex = {
  updatedAt: "2026-12-01T00:00:00Z",
  lines: [
    { line: "0.43", firstReleasedOn: "2026-11-01", supportEndsOn: null, latest: "v0.43.0" },
    { line: "0.42", firstReleasedOn: "2026-10-19", supportEndsOn: null, latest: "v0.42.0" },
  ],
  releases: [
    { version: "v0.43.0", line: "0.43", releasedOn: "2026-11-01", kind: "feature", advisories: [] },
    { version: "v0.42.0", line: "0.42", releasedOn: "2026-10-19", kind: "feature", advisories: [] },
  ],
};

const ROW: ReleaseCheckRow = {
  index: INDEX,
  indexCheckedAt: new Date("2026-12-05T10:00:00Z"),
  lastError: null,
  accounts: null,
  accountsReadBy: null,
};

const PROD: UpdateAccount = { accountId: "210987654321", label: "Production", region: "eu-west-1", managedByStack: null };
const STAGING: UpdateAccount = { accountId: "333344445555", label: "Staging", region: "us-east-1", managedByStack: null };

/** A mirrored install in us-east-1 with its stack id, so a 0.x target exists (spec 4.5, own bucket). */
const ENV = { AWS_REGION: "us-east-1", OPSYBOTS_STACK_ID: STACK_ID, OPSYBOTS_ARTIFACT_BUCKET: "acme-mirror" };

async function setup(over: Partial<LoadUpdateViewDeps> = {}) {
  const readStack = vi.fn(async (_stackId: string): Promise<DashboardStackState> => ({ status: "stable" }));
  const deps: LoadUpdateViewDeps = {
    running: "v0.42.0",
    readRow: async () => ROW,
    checksOn: () => true,
    accountId: async () => INSTALL_ACCOUNT,
    stack: () => ownStack(ENV),
    accounts: async () => [PROD, STAGING],
    readStack,
    ...over,
  };
  return { deps, readStack, load: makeLoadUpdateView(deps) };
}

describe("loadUpdateView: the plan", () => {
  it("plans from the stored index", async () => {
    const { load } = await setup();
    const view = await load();
    expect(view.check).toBe("ok");
    expect(view.running).toBe("v0.42.0");
    expect(view.plan?.target?.version).toBe("v0.43.0");
    expect(view.awsAccountId).toBe(INSTALL_ACCOUNT);
  });

  it("reads the plan alone without listing accounts or reading the stack", async () => {
    const accounts = vi.fn(async () => [PROD]);
    const { deps, readStack } = await setup({ accounts });
    const planned = await makeLoadUpdatePlan(deps)();
    expect(planned.check).toBe("ok");
    expect(planned.plan?.target?.version).toBe("v0.43.0");
    expect(accounts).not.toHaveBeenCalled();
    expect(readStack).not.toHaveBeenCalled();
  });

  it("still plans when the install's AWS account cannot be read: only the sign-in line loses the number", async () => {
    const { load } = await setup({ accountId: async () => null });
    const view = await load();
    expect(view.check).toBe("ok");
    expect(view.plan?.target?.version).toBe("v0.43.0");
    expect(view.awsAccountId).toBeNull();
  });

  it("says nothing has been checked yet when no index is stored", async () => {
    for (const row of [null, { ...ROW, index: null, indexCheckedAt: null }]) {
      const { load } = await setup({ readRow: async () => row });
      const view = await load();
      expect(view.check).toBe("not-checked");
      expect(view.plan).toBeNull();
      expect(view.checkedAt).toBeNull();
    }
  });

  it("ignores a stored index, its date and an old error while checks are off, and reads no stack", async () => {
    const { deps, load, readStack } = await setup({
      checksOn: () => false,
      readRow: async () => ({ ...ROW, lastError: "index:http-503" }),
    });
    const view = await load();
    expect(view).toMatchObject({ check: "off", plan: null, checkedAt: null, lastError: null, liveDashboard: null });
    expect(view.dashboard).toMatchObject({ templateUrl: null, cli: null, prefilled: false });
    expect(view.dashboard.consoleUrl).toContain("stackinfo?stackId=");
    expect(readStack).not.toHaveBeenCalled();
    expect(await makeLoadUpdatePlan(deps)()).toEqual({ check: "off", plan: null });
  });

  it("reports when the index was last read and the last stored error", async () => {
    const { load } = await setup({ readRow: async () => ({ ...ROW, lastError: "index:http-503" }) });
    const view = await load();
    expect(view.checkedAt).toEqual(ROW.indexCheckedAt);
    expect(view.lastError).toBe("index:http-503");
  });
});

describe("loadUpdateView: the dashboard stack", () => {
  it("reads the stack only when its id is set and there is a target, with the stack id", async () => {
    const { load, readStack } = await setup();
    const view = await load();
    expect(readStack).toHaveBeenCalledExactlyOnceWith(STACK_ID);
    expect(await view.liveDashboard).toEqual({
      stack: { status: "stable" },
      step: { kind: "dashboard", state: "todo", target: "v0.43.0", failure: null, nestedStackId: null, includesAgents: false },
    });
  });

  it("makes no DescribeStacks call without a target", async () => {
    const { load, readStack } = await setup({ readRow: async () => ({ ...ROW, index: { ...INDEX, releases: INDEX.releases.slice(1) } }) });
    const view = await load();
    expect(view.plan?.target).toBeNull();
    expect(readStack).not.toHaveBeenCalled();
    expect(view.liveDashboard).toBeNull();
    expect(view.steps.steps[0]).toEqual({ kind: "dashboard", state: "done", target: null, failure: null, nestedStackId: null, includesAgents: false });
  });

  it("makes no DescribeStacks call without a stack id, and still offers the stacks list and a command", async () => {
    const { load, readStack } = await setup({
      stack: () => ownStack({ AWS_REGION: "us-east-1", OPSYBOTS_ARTIFACT_BUCKET: "acme-mirror" }),
    });
    const view = await load();
    expect(readStack).not.toHaveBeenCalled();
    expect(view.liveDashboard).toBeNull();
    expect(view.dashboard.consoleUrl).toBe(
      "https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks",
    );
    // The stacks list carries no template, so the steps keep the paste.
    expect(view.dashboard.prefilled).toBe(false);
    expect(view.dashboard.cli).toContain(`--stack-name ${DEFAULT_DASHBOARD_STACK} `);
    expect(DEFAULT_DASHBOARD_STACK).toBe("opsybots-dashboard");
    expect(view.dashboard.cli).not.toMatch(/null|undefined/);
  });

  it("carries the live step for the stack's own state: in progress, or failed with its reason", async () => {
    const inProgress = await setup({ readStack: async () => ({ status: "in-progress" }) });
    expect((await (await inProgress.load()).liveDashboard)?.step.state).toBe("in-progress");

    const rolledBack = await setup({ readStack: async () => ({ status: "rolled-back", reason: "Nothing was changed.", nestedStackId: null }) });
    expect((await (await rolledBack.load()).liveDashboard)?.step).toEqual({
      kind: "dashboard",
      state: "failed",
      target: "v0.43.0",
      failure: "Nothing was changed.",
      nestedStackId: null,
      includesAgents: false,
    });
  });

  it("never waits on the stack read: the view resolves while the read is still pending", async () => {
    const { load } = await setup({ readStack: () => new Promise<DashboardStackState>(() => {}) });
    const view = await load();
    // Step 1 before the stack is read is "to do"; the live step arrives through liveDashboard.
    expect(view.steps.steps[0]).toEqual({ kind: "dashboard", state: "todo", target: "v0.43.0", failure: null, nestedStackId: null, includesAgents: false });
    expect(view.liveDashboard).toBeInstanceOf(Promise);
  });

  it("links the update with the template filled in, the template in the install's own bucket and the command that names the stack id", async () => {
    const { load } = await setup();
    const { dashboard } = await load();
    expect(dashboard.ownBucket).toBe(true);
    expect(dashboard.templateUrl).toBe(
      "https://acme-mirror.s3.us-east-1.amazonaws.com/cloudformation/v0.43.0/opsybots-dashboard.yaml",
    );
    expect(dashboard.consoleUrl).toBe(
      `https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/update/template?stackId=${encodeURIComponent(STACK_ID)}&templateURL=${encodeURIComponent(dashboard.templateUrl!)}`,
    );
    expect(dashboard.prefilled).toBe(true);
    expect(dashboard.cli).toContain(`--stack-name ${STACK_ID} `);
    expect(dashboard.cli).toContain(`--template-url ${dashboard.templateUrl} `);
  });

  it("hides the link, the template and the command when the region is unknown", async () => {
    const { load } = await setup({ stack: () => ownStack({ OPSYBOTS_STACK_ID: STACK_ID, OPSYBOTS_ARTIFACT_BUCKET: "acme-mirror" }) });
    const { dashboard } = await load();
    expect(dashboard).toEqual({ region: null, consoleUrl: null, prefilled: false, templateUrl: null, cli: null, ownBucket: true });
  });
});

describe("loadUpdateView: the accounts", () => {
  it("lists the active accounts it is given, matched to stored versions on the 12-digit AWS account id", async () => {
    const stored = [
      { connectedAccountId: PROD.accountId, awsAccountId: PROD.accountId, lowest: "v0.42.0", readAt: "2026-12-05T09:00:00.000Z" },
      // An account no longer connected is ignored.
      { connectedAccountId: "999988887777", awsAccountId: "999988887777", lowest: "v0.41.0", readAt: "2026-12-05T09:00:00.000Z" },
    ];
    const { load } = await setup({ readRow: async () => ({ ...ROW, accounts: stored }) });
    const { steps } = await load();
    expect(steps.steps.slice(1)).toEqual([
      {
        kind: "account",
        connectedAccountId: PROD.accountId,
        awsAccountId: PROD.accountId,
        label: "Production",
        region: "eu-west-1",
        stackName: null,
        state: "waiting",
        from: "v0.42.0",
      },
      {
        kind: "account",
        connectedAccountId: STAGING.accountId,
        awsAccountId: STAGING.accountId,
        label: "Staging",
        region: "us-east-1",
        stackName: null,
        state: "unknown",
        from: null,
      },
    ]);
    expect(steps.accountsLeft).toBe(1);
  });

  it("compares accounts with the running version once there is nothing for the dashboard to do", async () => {
    const stored = [
      { connectedAccountId: PROD.accountId, awsAccountId: PROD.accountId, lowest: "v0.41.0", readAt: "2026-12-05T09:00:00.000Z" },
      { connectedAccountId: STAGING.accountId, awsAccountId: STAGING.accountId, lowest: "v0.42.0", readAt: "2026-12-05T09:00:00.000Z" },
    ];
    const { load } = await setup({
      readRow: async () => ({ ...ROW, index: { ...INDEX, releases: INDEX.releases.slice(1) }, accounts: stored }),
    });
    const { steps } = await load();
    expect(steps.steps.map((s) => s.state)).toEqual(["done", "todo", "done"]);
  });
});

describe("loadUpdateNotice (spec 4.7, \"The notice\")", () => {
  const stored = (accountId: string, lowest: string) => ({
    connectedAccountId: accountId,
    awsAccountId: accountId,
    lowest,
    readAt: "2026-12-05T09:00:00.000Z",
  });
  /** No release after the running one: nothing for the dashboard to update to. */
  const CURRENT = { ...INDEX, releases: INDEX.releases.slice(1) };

  async function notice(over: Partial<LoadUpdateViewDeps> = {}) {
    const { deps, readStack } = await setup(over);
    return { variant: await makeLoadUpdateNotice(deps)(), readStack };
  }

  it("offers the update, and says when it carries security fixes", async () => {
    expect((await notice()).variant).toEqual({ kind: "target", version: "v0.43.0", security: false });

    const security = {
      ...INDEX,
      releases: INDEX.releases.map((r) => (r.version === "v0.43.0" ? { ...r, kind: "security" as const } : r)),
    };
    expect((await notice({ readRow: async () => ({ ...ROW, index: security }) })).variant).toEqual({
      kind: "target",
      version: "v0.43.0",
      security: true,
    });
  });

  it("puts the target ahead of accounts left", async () => {
    // PROD is behind, and the notice still offers v0.43.0 alone.
    const { variant } = await notice({ readRow: async () => ({ ...ROW, accounts: [stored(PROD.accountId, "v0.41.0")] }) });
    expect(variant).toEqual({ kind: "target", version: "v0.43.0", security: false });
  });

  it("counts the accounts left once the dashboard has nothing to update to", async () => {
    const { variant } = await notice({
      readRow: async () => ({
        ...ROW,
        index: CURRENT,
        accounts: [stored(PROD.accountId, "v0.41.0"), stored(STAGING.accountId, "v0.40.0")],
      }),
    });
    expect(variant).toEqual({ kind: "finish", accountsLeft: 2 });
  });

  it("never counts an account it could not read, one already current, or one no longer connected", async () => {
    const { variant } = await notice({
      readRow: async () => ({
        ...ROW,
        index: CURRENT,
        accounts: [
          stored(PROD.accountId, "unknown"),
          stored(STAGING.accountId, "v0.42.0"),
          stored("999988887777", "v0.30.0"),
        ],
      }),
    });
    expect(variant).toBeNull();
  });

  it("the notice counts no managed account", async () => {
    const managed = { ...PROD, managedByStack: STACK_ID };
    const { variant } = await notice({
      accounts: async () => [managed, STAGING],
      readRow: async () => ({
        ...ROW,
        index: CURRENT,
        accounts: [stored(PROD.accountId, "v0.40.0"), stored(STAGING.accountId, "v0.40.0")],
      }),
    });
    expect(variant).toEqual({ kind: "finish", accountsLeft: 1 });
  });

  it("offers no stored update while checks are off, and still counts the accounts left", async () => {
    const off = { checksOn: () => false };
    expect((await notice(off)).variant).toBeNull();
    const behind = { ...ROW, accounts: [stored(PROD.accountId, "v0.41.0")] };
    expect((await notice({ ...off, readRow: async () => behind })).variant).toEqual({ kind: "finish", accountsLeft: 1 });
  });

  it("shows nothing when there is nothing to update", async () => {
    expect((await notice({ readRow: async () => ({ ...ROW, index: CURRENT }) })).variant).toBeNull();
  });

  it("with no plan (no index yet, a development build), shows only accounts left", async () => {
    const behind = { ...ROW, accounts: [stored(PROD.accountId, "v0.41.0")] };
    expect((await notice({ readRow: async () => ({ ...behind, index: null }) })).variant).toEqual({
      kind: "finish",
      accountsLeft: 1,
    });

    // Without a stored row there is nothing to say.
    expect((await notice({ readRow: async () => null })).variant).toBeNull();
    // A development build's version does not parse, so no account can be compared with it.
    expect((await notice({ running: "dev", readRow: async () => behind })).variant).toBeNull();
  });

  it("never reads the dashboard's stack or the install's AWS account, even with a target and a stack id", async () => {
    const accountId = vi.fn(async () => INSTALL_ACCOUNT);
    const { readStack } = await notice({ accountId });
    expect(readStack).not.toHaveBeenCalled();
    expect(accountId).not.toHaveBeenCalled();
  });
});

describe("withStackReadMarker", () => {
  it("logs a failed stack read by command and error NAME only, and rethrows so the read stays unknown", async () => {
    const write = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      const err = Object.assign(new Error("connect ETIMEDOUT 10.0.0.1:443 arn:aws:secret"), { name: "TimeoutError" });
      const send = withStackReadMarker(async () => {
        throw err;
      });
      await expect(send(new DescribeStacksCommand({ StackName: STACK_ID }))).rejects.toBe(err);
      await expect(send(new DescribeStackEventsCommand({ StackName: STACK_ID }))).rejects.toBe(err);
      const lines = write.mock.calls.map((c) => JSON.parse(String(c[0])));
      expect(lines).toEqual([
        { opsEvent: OPS_EVENTS.updatesStackReadFailed, level: "info", command: "DescribeStacks", error: "TimeoutError" },
        { opsEvent: OPS_EVENTS.updatesStackReadFailed, level: "info", command: "DescribeStackEvents", error: "TimeoutError" },
      ]);
      expect(String(write.mock.calls[0]![0])).not.toContain("ETIMEDOUT");
      expect(String(write.mock.calls[0]![0])).not.toContain(STACK_ID);
    } finally {
      write.mockRestore();
    }
  });

  it("passes an answer through untouched and logs nothing", async () => {
    const write = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      const answer = { Stacks: [{ StackStatus: "UPDATE_COMPLETE" }] };
      const send = withStackReadMarker(async () => answer);
      expect(await send(new DescribeStacksCommand({ StackName: STACK_ID }))).toBe(answer);
      expect(write).not.toHaveBeenCalled();
    } finally {
      write.mockRestore();
    }
  });
});
