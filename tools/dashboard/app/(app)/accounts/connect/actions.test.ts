// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

const validForm = (overrides: Record<string, unknown> = {}) => ({
  accountId: "111122223333",
  label: "Prod",
  launchRegion: "us-east-1",
  scanRegions: "us-east-1",
  resourcePrefix: "opsybots",
  agents: ["cost-watchdog"],
  ...overrides,
});

const HUB_ARN = "arn:aws:iam::999999999999:role/hub";

/** The parameters a launch URL pre-fills. They sit after the console's fragment. */
const launchParams = (res: unknown) =>
  new URLSearchParams((res as { launchUrl: string }).launchUrl.split("#")[1]!.split("?")[1]);

/** The ResourcePrefix a launch URL pre-fills. */
const launchPrefix = (res: unknown) => launchParams(res).get("param_ResourcePrefix");

/** The Region a launch URL opens the CloudFormation console in, which is where the stack lands. */
const launchRegion = (res: unknown) =>
  new URL((res as { launchUrl: string }).launchUrl).searchParams.get("region");

/** Wires the four dependencies startOnboarding needs: rbac, tenant resolution, the accounts repo,
 *  and the dashboard's principal. Each test overrides only what it needs. */
function mockDeps(opts: {
  // A real pending row always carries the prefix and the Region it was created with: the stored
  // role ARN and findings bucket are derived from the prefix, and the connection check lists that
  // bucket through a client pinned to the Region. It carries no agent list: the Account the repo
  // returns has none. A row the deploy wizard made carries no stackName here (the field is
  // optional, and a legacy row has none); one made by "Connect agents already deployed" names the
  // stack the admin entered.
  pending?: { externalId: string; resourcePrefix: string; region: string; stackName?: string | null } | null;
  create?: ReturnType<typeof vi.fn>;
  admin?: boolean;
} = {}) {
  const create = opts.create ?? vi.fn(async () => undefined);
  // Rest-typed so the assertions below can index into mock.calls; a bare vi.fn() infers a
  // zero-argument signature and tsc rejects calls[0][1].
  const recordFor = vi.fn(async (..._args: unknown[]) => undefined);

  // The admin check runs through the audited gate now, so the gate is the seam: a not-ok answer
  // is what "a non-admin called this" looks like from inside the action. The tenant context comes
  // back from the gate too, so this replaces the old resolveTenant double.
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
  vi.doMock("@/lib/tenancy/current-tenant", () => ({
    resolveTenant: async () => ({ tenantId: "t-1" }),
  }));
  vi.doMock("@/lib/tenancy/accounts-repo", () => ({
    getAccountsRepo: () => ({
      getForTenant: async () => null,
      hasDisabled: async () => false,
      getPendingForTenant: async () => opts.pending ?? null,
      create,
    }),
  }));
  vi.doMock("@/lib/onboarding/hub-principal", () => ({
    resolveHubPrincipalArn: async () => HUB_ARN,
  }));

  return { create, recordFor };
}

beforeEach(() => {
  vi.resetModules();
  vi.clearAllMocks();
});

describe("startOnboarding", () => {
  it("connects an account", async () => {
    const { create } = mockDeps();
    const { startOnboarding } = await import("./actions");
    expect(await startOnboarding(validForm())).toMatchObject({ ok: true });
    expect(create).toHaveBeenCalled();
  });

  it("resumes a pending connection", async () => {
    mockDeps({ pending: { externalId: "existing-external-id", resourcePrefix: "opsybots", region: "us-east-1" } });
    const { startOnboarding } = await import("./actions");
    expect(await startOnboarding(validForm())).toMatchObject({ ok: true, resumed: true });
  });

  // Resuming creates no connection row, so recording there would count one connect twice.
  it("records the connect only on the branch that creates the row", async () => {
    const first = mockDeps();
    const { startOnboarding } = await import("./actions");
    await startOnboarding(validForm());
    expect(first.recordFor).toHaveBeenCalledTimes(1);
    expect(first.recordFor.mock.calls[0]![1]).toBe("account.connected");
    expect(first.recordFor.mock.calls[0]![3]).toMatchObject({
      type: "connected_account",
      id: "111122223333",
      label: "Prod",
    });

    vi.resetModules();
    const resumed = mockDeps({
      pending: { externalId: "existing-external-id", resourcePrefix: "opsybots", region: "us-east-1" },
    });
    const mod = await import("./actions");
    await mod.startOnboarding(validForm());
    expect(resumed.recordFor).not.toHaveBeenCalled();
  });

  it("refuses a non-admin before touching the accounts repo", async () => {
    const { create } = mockDeps({
      admin: false,
    });
    const { startOnboarding } = await import("./actions");
    expect(await startOnboarding(validForm())).toEqual({
      ok: false,
      message: "Connecting accounts requires an admin role.",
    });
    expect(create).not.toHaveBeenCalled();
  });
});

// The stored role ARN and findings bucket are derived from the prefix the pending row was created
// with, so a resumed launch link under any other prefix builds a stack the probe never finds. The
// same goes for the Region: the probe lists the bucket through a client pinned to the stored one.
describe("startOnboarding resuming a pending connection", () => {
  const RESUME_REFUSAL =
    'This account already has a connection in progress, using the resource prefix "acme". Leave the prefix empty or set it to "acme" to resume it, or remove it on the Accounts page to start over with a different prefix.';
  const REGION_REFUSAL =
    'This account already has a connection in progress, using the launch region "eu-west-1". Set the launch region to "eu-west-1" to resume it, or remove it on the Accounts page to start over in a different region.';

  // S3 answers a request signed for the wrong Region with a 301 PermanentRedirect, which the
  // probe's client does not follow, and the probe reads any listing failure as "scanning". So a
  // stack launched in another Region never activates. The form submits us-east-1, the wizard's
  // first option, which is what an admin who leaves the select alone sends.
  it("refuses a resume that names a different launch region", async () => {
    const { create } = mockDeps({
      pending: { externalId: "existing-external-id", resourcePrefix: "acme", region: "eu-west-1" },
    });
    const { startOnboarding } = await import("./actions");
    expect(await startOnboarding(validForm({ resourcePrefix: "acme" }))).toEqual({
      ok: false,
      message: REGION_REFUSAL,
    });
    expect(create).not.toHaveBeenCalled();
  });

  // A row made by "Connect agents already deployed" names a stack that already exists. Resuming it
  // here would build a launch link for a NEW opsybots-onboarding stack under the same prefix, which
  // collides with the existing one and rolls back. This check comes before the prefix and Region
  // checks, so the row below differs from the submit in all three and the stack refusal still wins.
  it("refuses to resume a row that connects an existing stack, whatever else differs", async () => {
    const { create } = mockDeps({
      pending: {
        externalId: "existing-external-id",
        resourcePrefix: "acme",
        region: "eu-west-1",
        stackName: "acme-onboarding",
      },
    });
    const { startOnboarding } = await import("./actions");
    expect(await startOnboarding(validForm())).toEqual({
      ok: false,
      message:
        'This account already has a connection in progress for the existing stack "acme-onboarding". Finish it with Connect agents already deployed, or remove it on the Accounts page to start over.',
    });
    expect(create).not.toHaveBeenCalled();
  });

  it("resumes a row whose stack is the one this wizard launches, or one with no stack name", async () => {
    for (const stackName of ["opsybots-onboarding", null, undefined]) {
      vi.resetModules();
      mockDeps({
        pending: { externalId: "existing-external-id", resourcePrefix: "acme", region: "us-east-1", stackName },
      });
      const { startOnboarding } = await import("./actions");
      const res = await startOnboarding(validForm({ resourcePrefix: "acme" }));
      expect(res, String(stackName)).toMatchObject({ ok: true, resumed: true });
    }
  });

  it("resumes a submit naming the same launch region, and launches there", async () => {
    mockDeps({
      pending: { externalId: "existing-external-id", resourcePrefix: "acme", region: "eu-west-1" },
    });
    const { startOnboarding } = await import("./actions");
    const res = await startOnboarding(
      validForm({ resourcePrefix: "acme", launchRegion: "eu-west-1", scanRegions: "eu-west-1" }),
    );
    expect(res).toMatchObject({ ok: true, resumed: true });
    expect(launchRegion(res)).toBe("eu-west-1");
  });

  // The agent set is benign on a resume: it names no role, bucket or Region the probe looks for,
  // and everything that acts on which agents run reads the live functions rather than the row.
  // So a resume deploys the agents just chosen instead of refusing a different set.
  it("deploys the agents a resume submits", async () => {
    mockDeps({
      pending: { externalId: "existing-external-id", resourcePrefix: "acme", region: "us-east-1" },
    });
    const { startOnboarding } = await import("./actions");
    const res = await startOnboarding(validForm({ resourcePrefix: "acme", agents: ["iam-auditor"] }));
    expect(res).toMatchObject({ ok: true, resumed: true });
    expect(launchParams(res).get("param_DeployIamAuditor")).toBe("yes");
    expect(launchParams(res).get("param_DeployCostWatchdog")).toBe("no");
  });

  it("resumes a submit naming the same prefix", async () => {
    mockDeps({
      pending: { externalId: "existing-external-id", resourcePrefix: "acme", region: "us-east-1" },
    });
    const { startOnboarding } = await import("./actions");
    const res = await startOnboarding(validForm({ resourcePrefix: "acme" }));
    expect(res).toMatchObject({ ok: true, resumed: true });
    expect(launchPrefix(res)).toBe("acme");
  });

  it("refuses a resume that names a different prefix", async () => {
    const { create } = mockDeps({
      pending: { externalId: "existing-external-id", resourcePrefix: "acme", region: "us-east-1" },
    });
    const { startOnboarding } = await import("./actions");
    expect(await startOnboarding(validForm({ resourcePrefix: "opsybots" }))).toEqual({
      ok: false,
      message: RESUME_REFUSAL,
    });
    expect(create).not.toHaveBeenCalled();
  });

  // The case customer-edition E made easy to reach: the empty field now defaults to
  // opsybots-<account id>, which differs from a prefix the admin typed the first time.
  it("resumes an empty-prefix submit under the stored prefix, not the account-id default", async () => {
    mockDeps({
      pending: { externalId: "existing-external-id", resourcePrefix: "acme", region: "us-east-1" },
    });
    const { startOnboarding } = await import("./actions");
    const res = await startOnboarding(validForm({ resourcePrefix: "" }));
    expect(res).toMatchObject({ ok: true, resumed: true });
    expect(launchPrefix(res)).toBe("acme");
  });

  it("refuses a resume that names a different prefix, in the same words", async () => {
    mockDeps({
      pending: { externalId: "existing-external-id", resourcePrefix: "acme", region: "us-east-1" },
    });
    const { startOnboarding } = await import("./actions");
    expect(await startOnboarding(validForm({ resourcePrefix: "opsybots-111122223333" }))).toEqual({
      ok: false,
      message: RESUME_REFUSAL,
    });
  });

  it("refuses a resume that names a different launch region, in the same words", async () => {
    const { create } = mockDeps({
      pending: { externalId: "existing-external-id", resourcePrefix: "acme", region: "eu-west-1" },
    });
    const { startOnboarding } = await import("./actions");
    expect(await startOnboarding(validForm({ resourcePrefix: "" }))).toEqual({
      ok: false,
      message: REGION_REFUSAL,
    });
    expect(create).not.toHaveBeenCalled();
  });
});

describe("startOnboarding default prefix", () => {
  it("names an empty-prefix connection opsybots-<account id>", async () => {
    const create = vi.fn(async (..._args: unknown[]) => undefined);
    mockDeps({ create });
    const { startOnboarding } = await import("./actions");
    const res = await startOnboarding(validForm({ resourcePrefix: "" }));
    expect(res).toMatchObject({ ok: true });
    expect(create.mock.calls[0]![1]).toMatchObject({ resourcePrefix: "opsybots-111122223333" });
    expect((res as { launchUrl: string }).launchUrl).toContain("opsybots-111122223333");
  });
});
