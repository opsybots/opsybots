// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const validForm = (overrides: Record<string, unknown> = {}) => ({
  accountId: "111122223333",
  label: "Production",
  region: "us-east-1",
  stackName: "acme-onboarding",
  resourcePrefix: "acme-scan",
  ...overrides,
});

const DASHBOARD_ARN = "arn:aws:iam::999999999999:role/opsybots-dashboard";

/** The same seams as actions.test.ts's mockDeps (the audited gate, the access guard, the accounts
 *  repo, the dashboard's principal), plus control over the already-connected and disabled checks. */
function mockDeps(opts: {
  pending?: { externalId: string; resourcePrefix: string; region: string; stackName: string | null } | null;
  active?: boolean;
  managed?: boolean;
  disabled?: boolean;
  admin?: boolean;
  principal?: string | null;
} = {}) {
  const create = vi.fn(async (..._args: unknown[]) => undefined);
  const recordFor = vi.fn(async (..._args: unknown[]) => undefined);
  const getForTenant = vi.fn(async () =>
    opts.active || opts.managed
      ? { accountId: "111122223333", managedByStack: opts.managed ? "arn:aws:cloudformation:us-east-1:111122223333:stack/dash/1" : null }
      : null,
  );

  vi.doMock("@/lib/audit/gate", () => ({
    auditedGate: vi.fn(async () =>
      opts.admin === false
        ? { ok: false }
        : {
            ok: true,
            ctx: {
              tenantId: "t-1",
              userId: "u-1",
              email: "a@example.com",
              role: "admin",
              scope: { kind: "all" },
            },
          },
    ),
    recordFor,
    auditBestEffort: async (_action: string, write: () => Promise<void>) => {
      try {
        await write();
      } catch {
        /* mirrors the real helper: swallow */
      }
    },
  }));
  vi.doMock("@/lib/entitlement/guard", () => ({ requireTenantAccess: vi.fn(async () => undefined) }));
  vi.doMock("@/lib/tenancy/accounts-repo", () => ({
    getAccountsRepo: () => ({
      getForTenant,
      hasDisabled: async () => opts.disabled ?? false,
      getPendingForTenant: async () => opts.pending ?? null,
      create,
    }),
  }));
  vi.doMock("@/lib/onboarding/hub-principal", () => ({
    resolveHubPrincipalArn: async () => (opts.principal === undefined ? DASHBOARD_ARN : opts.principal),
  }));

  return { create, recordFor, getForTenant };
}

beforeEach(() => {
  vi.resetModules();
  vi.clearAllMocks();
});

describe("startExistingConnect", () => {
  it("records a pending connection for the stack as it is, and returns the two-parameter update", async () => {
    const { create } = mockDeps();
    const { startExistingConnect } = await import("./actions");
    const res = await startExistingConnect(validForm());

    expect(res).toMatchObject({ ok: true, accountId: "111122223333", resumed: false });
    expect(create).toHaveBeenCalledTimes(1);
    const row = create.mock.calls[0]![1] as Record<string, unknown>;
    expect(row).toMatchObject({
      accountId: "111122223333",
      label: "Production",
      roleArn: "arn:aws:iam::111122223333:role/acme-scan-dashboard-reader",
      region: "us-east-1",
      resourcePrefix: "acme-scan",
      stackName: "acme-onboarding",
      enabledAgents: null,
      status: "pending",
    });
    expect(row.externalId).toMatch(/^[0-9a-f]{32}$/);

    const { instructions } = res as {
      instructions: { resourcePrefix: string; consoleUrl: string; changes: { param: string; value: string }[]; cli: string };
    };
    // The steps tell the admin which prefix the stack's parameters page must show.
    expect(instructions.resourcePrefix).toBe("acme-scan");
    expect(instructions.consoleUrl).toBe(
      "https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks?filteringText=acme-onboarding",
    );
    expect(instructions.changes).toEqual([
      { param: "DashboardPrincipalArn", value: DASHBOARD_ARN },
      { param: "ExternalId", value: row.externalId },
    ]);
    expect(instructions.cli).toContain("--stack-name acme-onboarding --region us-east-1");
    expect(instructions.cli).toContain(`ParameterKey=ExternalId,ParameterValue=${row.externalId as string}`);
  });

  it("records account.connected once, saying it came from an existing stack", async () => {
    const { recordFor } = mockDeps();
    const { startExistingConnect } = await import("./actions");
    await startExistingConnect(validForm());
    expect(recordFor).toHaveBeenCalledTimes(1);
    expect(recordFor.mock.calls[0]![1]).toBe("account.connected");
    expect(recordFor.mock.calls[0]![3]).toMatchObject({ type: "connected_account", id: "111122223333", label: "Production" });
    expect(recordFor.mock.calls[0]![4]).toEqual({
      region: "us-east-1",
      resourcePrefix: "acme-scan",
      stackName: "acme-onboarding",
      via: "existing_stack",
    });
  });

  it("resumes a pending connection with its original ExternalId, creating and recording nothing", async () => {
    const { create, recordFor } = mockDeps({
      pending: { externalId: "feedfacefeedfacefeedfacefeedface", resourcePrefix: "acme-scan", region: "us-east-1", stackName: "acme-onboarding" },
    });
    const { startExistingConnect } = await import("./actions");
    const res = await startExistingConnect(validForm());
    expect(res).toMatchObject({ ok: true, resumed: true });
    expect((res as { instructions: { changes: { value: string }[] } }).instructions.changes[1]!.value).toBe(
      "feedfacefeedfacefeedfacefeedface",
    );
    expect((res as { instructions: { resourcePrefix: string } }).instructions.resourcePrefix).toBe("acme-scan");
    expect(create).not.toHaveBeenCalled();
    expect(recordFor).not.toHaveBeenCalled();
  });

  it("refuses to resume a pending connection for another stack", async () => {
    const { create } = mockDeps({
      pending: { externalId: "feedfacefeedfacefeedfacefeedface", resourcePrefix: "acme-scan", region: "us-east-1", stackName: "opsybots-onboarding" },
    });
    const { startExistingConnect } = await import("./actions");
    expect(await startExistingConnect(validForm())).toEqual({
      ok: false,
      message:
        'This account already has a connection in progress, for the stack "opsybots-onboarding". Set the stack name to "opsybots-onboarding" to resume it, or remove it on the Accounts page to start over.',
    });
    expect(create).not.toHaveBeenCalled();
  });

  // An account already connected through the deploy wizard is refused the same way here.
  it("refuses an account that is already connected, as the deploy wizard does", async () => {
    const { create } = mockDeps({ active: true });
    const { startExistingConnect } = await import("./actions");
    expect(await startExistingConnect(validForm())).toEqual({ ok: false, message: "That account is already connected." });
    expect(create).not.toHaveBeenCalled();
  });

  it("refuses an account whose connection broke, as the deploy wizard does", async () => {
    const { create } = mockDeps({ disabled: true });
    const { startExistingConnect } = await import("./actions");
    expect(await startExistingConnect(validForm())).toEqual({
      ok: false,
      message:
        "That account was disabled (its connection broke). Remove it first, on its own page at the dashboard's address " +
        "followed by /accounts/111122223333 (the Accounts page does not list it): under Tear down agents choose Start " +
        "teardown, delete its agents stack if it is still there, and choose Recheck. Then reconnect.",
    });
    expect(create).not.toHaveBeenCalled();
  });

  it("refuses a non-admin before touching the accounts repo", async () => {
    const { create, getForTenant } = mockDeps({ admin: false });
    const { startExistingConnect } = await import("./actions");
    expect(await startExistingConnect(validForm())).toEqual({
      ok: false,
      message: "Connecting accounts requires an admin role.",
    });
    expect(getForTenant).not.toHaveBeenCalled();
    expect(create).not.toHaveBeenCalled();
  });

  it("refuses invalid input with the schema's message", async () => {
    const { create } = mockDeps();
    const { startExistingConnect } = await import("./actions");
    expect(await startExistingConnect(validForm({ stackName: "my stack" }))).toEqual({
      ok: false,
      message: "A stack name starts with a letter and holds only letters, digits and hyphens",
    });
    expect(create).not.toHaveBeenCalled();
  });

  it("refuses when the dashboard does not know its own principal", async () => {
    const { create } = mockDeps({ principal: null });
    const { startExistingConnect } = await import("./actions");
    expect(await startExistingConnect(validForm())).toEqual({
      ok: false,
      message: "The dashboard does not know its own IAM role. Set OPSYBOTS_HUB_PRINCIPAL_ARN on the server and retry.",
    });
    expect(create).not.toHaveBeenCalled();
  });

  // The update command cannot carry a comma, whitespace or a quote, and the principal is the one
  // value an operator sets by hand. The command is built before anything is written, so a principal
  // it cannot carry leaves no pending row and no audit record behind.
  it("writes nothing when the update command cannot be built", async () => {
    const { create, recordFor } = mockDeps({
      principal: "arn:aws:iam::999999999999:role/a,b",
    });
    const { startExistingConnect } = await import("./actions");
    expect(await startExistingConnect(validForm())).toEqual({
      ok: false,
      message:
        "This dashboard's principal (OPSYBOTS_HUB_PRINCIPAL_ARN) holds a character the update command cannot carry. Set it to a plain role ARN and retry.",
    });
    expect(create).not.toHaveBeenCalled();
    expect(recordFor).not.toHaveBeenCalled();
  });
});

describe("an account the dashboard's own stack manages", () => {
  it("startOnboarding and startExistingConnect refuse a managed account with STACK_MANAGED_CONNECT_REFUSAL", async () => {
    const { create } = mockDeps({ managed: true });
    const { startOnboarding, startExistingConnect } = await import("./actions");
    const expected = { ok: false, message: "This account's agents are already part of your dashboard's stack." };
    expect(
      await startOnboarding({ accountId: "111122223333", label: "Prod", launchRegion: "us-east-1", scanRegions: "us-east-1", resourcePrefix: "opsybots", agents: ["cost-watchdog"] }),
    ).toEqual(expected);
    expect(await startExistingConnect(validForm())).toEqual(expected);
    expect(create).not.toHaveBeenCalled();
  });

  it("an ordinary connected account keeps the already-connected line", async () => {
    mockDeps({ active: true });
    const { startExistingConnect } = await import("./actions");
    expect(await startExistingConnect(validForm())).toEqual({ ok: false, message: "That account is already connected." });
  });
});
