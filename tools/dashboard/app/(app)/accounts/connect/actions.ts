// SPDX-License-Identifier: Apache-2.0
"use server";

import { requireTenantAccess } from "@/lib/entitlement/guard";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { auditedGate, recordFor, auditBestEffort } from "@/lib/audit/gate";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";
import { OnboardingInput } from "@/lib/onboarding/input";
import { prefixGiven, withDefaultPrefix } from "@/lib/onboarding/resource-prefix";
import { generateExternalId } from "@/lib/onboarding/external-id";
import { agentDeployParams } from "@/lib/onboarding/agents";
import {
  buildLaunchUrl,
  expectedRoleArn,
  DEFAULT_ARTIFACT_VERSION,
  ONBOARDING_STACK_NAME,
} from "@/lib/onboarding/launch-url";
import { resolveHubPrincipalArn } from "@/lib/onboarding/hub-principal";
import { buildUpdateConsoleUrl } from "@/lib/onboarding/update-url";
import {
  ExistingStackInput,
  buildExistingStackCli,
  existingResumeMismatch,
  type ExistingStackInstructions,
} from "@/lib/onboarding/existing-stack";
import type { AccountsRepo } from "@/lib/tenancy/accounts-repo";
import type { ViewerScope } from "@/lib/auth/viewer-scope";
import { isStackManaged, STACK_MANAGED_CONNECT_REFUSAL } from "@/lib/onboarding/stack-managed";

/** Shown when the dashboard does not know its own principal, which every trust update names. */
const HUB_PRINCIPAL_MISSING = "The dashboard does not know its own IAM role. Set OPSYBOTS_HUB_PRINCIPAL_ARN on the server and retry.";

/**
 * A disabled row blocks a new connection. What removes it is the account page's teardown: Start teardown
 * accepts a row in any status, and Recheck deletes the row once the probe finds the reader role gone. The
 * Accounts page lists no disabled row, so the copy gives the page's path.
 */
function disabledRefusal(accountId: string): string {
  return (
    "That account was disabled (its connection broke). Remove it first, on its own page at the dashboard's address " +
    `followed by /accounts/${accountId} (the Accounts page does not list it): under Tear down agents choose Start ` +
    "teardown, delete its agents stack if it is still there, and choose Recheck. Then reconnect."
  );
}

/** Why this account cannot be connected at all, or null. Shared by both connect paths. */
async function connectedRefusal(
  repo: AccountsRepo,
  tenantId: string,
  accountId: string,
  scope: ViewerScope,
): Promise<string | null> {
  const existing = await repo.getForTenant(tenantId, accountId, scope);
  if (existing && isStackManaged(existing)) return STACK_MANAGED_CONNECT_REFUSAL;
  if (existing) return "That account is already connected.";
  if (await repo.hasDisabled(tenantId, accountId)) return disabledRefusal(accountId);
  return null;
}

export type StartResult =
  | { ok: true; accountId: string; launchUrl: string; resumed: boolean }
  | { ok: false; message: string };

/** Validate input, persist a pending account, and return its pre-filled Launch URL. */
export async function startOnboarding(raw: unknown): Promise<StartResult> {
  // Outsiders are turned away before anything else.
  await requireTenantAccess();

  const parsed = OnboardingInput.safeParse(withDefaultPrefix(raw));
  if (!parsed.success) {
    return { ok: false, message: parsed.error.issues[0]?.message ?? "Invalid input" };
  }
  const input = parsed.data;

  const g = await auditedGate("admin", AUDIT_ACTIONS.accountConnected, {
    type: "connected_account",
    id: input.accountId,
    label: input.label,
  });
  if (!g.ok) return { ok: false, message: "Connecting accounts requires an admin role." };

  const { tenantId, scope } = g.ctx;
  const repo = getAccountsRepo();
  const version = process.env.OPSYBOTS_ARTIFACT_VERSION?.trim() || DEFAULT_ARTIFACT_VERSION;

  const refused = await connectedRefusal(repo, tenantId, input.accountId, scope);
  if (refused) return { ok: false, message: refused };

  const hubArn = await resolveHubPrincipalArn();
  if (!hubArn) return { ok: false, message: HUB_PRINCIPAL_MISSING };

  // Resume an in-flight onboarding with its ORIGINAL ExternalId: the launched
  // stack baked it in, so regenerating would silently break the trust match.
  const pending = await repo.getPendingForTenant(tenantId, input.accountId);

  // A pending row made by "Connect agents already deployed" names a stack that already exists.
  // Resuming it here would build a launch link for a NEW stack under the same prefix, which collides
  // with the existing one and rolls back, so the admin is sent back to the path that made the row.
  // A row with no stack name (written before the column) is a deploy-wizard row and resumes as ever.
  // This comes first so it wins over the prefix and Region checks below.
  if (pending && pending.stackName && pending.stackName !== ONBOARDING_STACK_NAME) {
    return {
      ok: false,
      message: `This account already has a connection in progress for the existing stack "${pending.stackName}". Finish it with Connect agents already deployed, or remove it on the Accounts page to start over.`,
    };
  }

  const externalId = pending?.externalId ?? generateExternalId();

  // And with its ORIGINAL prefix: the stored role ARN and findings bucket are derived from it, so
  // a launch link under any other prefix builds a stack the connection check never finds. An empty
  // field asks for the default, which for a resume is the connection's own prefix; a different
  // prefix the admin typed is refused rather than silently swapped.
  if (pending && prefixGiven(raw) && input.resourcePrefix !== pending.resourcePrefix) {
    return {
      ok: false,
      message: `This account already has a connection in progress, using the resource prefix "${pending.resourcePrefix}". Leave the prefix empty or set it to "${pending.resourcePrefix}" to resume it, or remove it on the Accounts page to start over with a different prefix.`,
    };
  }
  const resourcePrefix = pending?.resourcePrefix ?? input.resourcePrefix;

  // And in its ORIGINAL Region: the connection check lists the findings bucket through a client
  // pinned to the stored Region, and S3 answers a request for the wrong one with a redirect that
  // client does not follow, so a stack launched anywhere else never verifies. The wizard's select
  // always sends a Region, so a different one is refused rather than silently swapped.
  if (pending && input.launchRegion !== pending.region) {
    return {
      ok: false,
      message: `This account already has a connection in progress, using the launch region "${pending.region}". Set the launch region to "${pending.region}" to resume it, or remove it on the Accounts page to start over in a different region.`,
    };
  }

  if (!pending) {
    await repo.create(tenantId, {
      accountId: input.accountId,
      label: input.label,
      roleArn: expectedRoleArn(input.accountId, input.resourcePrefix),
      externalId,
      region: input.launchRegion,
      resourcePrefix: input.resourcePrefix,
      enabledAgents: input.agents,
      stackName: ONBOARDING_STACK_NAME,
      status: "pending",
    });
    // Only the branch that actually creates the connection records the event. Resuming an
    // in-flight onboarding creates nothing, so recording there would double-count one connect.
    await auditBestEffort(AUDIT_ACTIONS.accountConnected, () =>
      recordFor(
        g.ctx,
        AUDIT_ACTIONS.accountConnected,
        "success",
        { type: "connected_account", id: input.accountId, label: input.label },
        { region: input.launchRegion, resourcePrefix: input.resourcePrefix, agents: input.agents },
      ),
    );
  }

  const launchUrl = buildLaunchUrl({
    launchRegion: input.launchRegion,
    artifactVersion: version,
    dashboardPrincipalArn: hubArn,
    externalId,
    scanRegions: input.scanRegions,
    resourcePrefix,
    orgContext: input.orgContext,
    // The agents come from this submit even on a resume, while the row keeps the list it was
    // created with. That is benign: the agent set names no role, bucket or Region the connection
    // check looks for, and everything that acts on which agents run reads the live functions.
    // Nothing displays the stored list since the operator console left (the footprint page reads
    // the live functions too), and a reconfigure's Recheck rewrites it from the live functions.
    deploy: agentDeployParams(input.agents),
  });

  return { ok: true, accountId: input.accountId, launchUrl, resumed: Boolean(pending) };
}

export type ExistingStartResult =
  | { ok: true; accountId: string; instructions: ExistingStackInstructions; resumed: boolean }
  | { ok: false; message: string };

/**
 * Connect agents that are already deployed (customer-edition cutover spec 4.2.1): record a pending
 * connection for the stack as it is, and return the two-parameter update that points it here.
 * Nothing in AWS changes until an admin applies that update in the account.
 */
export async function startExistingConnect(raw: unknown): Promise<ExistingStartResult> {
  await requireTenantAccess();

  const parsed = ExistingStackInput.safeParse(raw);
  if (!parsed.success) {
    return { ok: false, message: parsed.error.issues[0]?.message ?? "Invalid input" };
  }
  const input = parsed.data;

  const target = { type: "connected_account" as const, id: input.accountId, label: input.label };
  const g = await auditedGate("admin", AUDIT_ACTIONS.accountConnected, target);
  if (!g.ok) return { ok: false, message: "Connecting accounts requires an admin role." };

  const { tenantId, scope } = g.ctx;
  const repo = getAccountsRepo();

  const refused = await connectedRefusal(repo, tenantId, input.accountId, scope);
  if (refused) return { ok: false, message: refused };

  const hubArn = await resolveHubPrincipalArn();
  if (!hubArn) return { ok: false, message: HUB_PRINCIPAL_MISSING };

  // A pending connection keeps its ExternalId, prefix, Region and stack name: the connection check
  // looks for exactly those.
  const pending = await repo.getPendingForTenant(tenantId, input.accountId);
  if (pending) {
    const mismatch = existingResumeMismatch(pending, input);
    if (mismatch) return { ok: false, message: mismatch };
  }
  const externalId = pending?.externalId ?? generateExternalId();

  // The update command is built BEFORE anything is written. It refuses a value it cannot carry (a
  // comma, whitespace or a quote), and the only one an operator sets by hand is this dashboard's own
  // principal, so a bad one must not leave a pending row and an audit record behind it.
  const where = { region: input.region, stackName: input.stackName };
  let cli: string;
  try {
    cli = buildExistingStackCli({ ...where, dashboardPrincipalArn: hubArn, externalId });
  } catch {
    return {
      ok: false,
      message:
        "This dashboard's principal (OPSYBOTS_HUB_PRINCIPAL_ARN) holds a character the update command cannot carry. Set it to a plain role ARN and retry.",
    };
  }
  const instructions: ExistingStackInstructions = {
    ...where,
    // On a resume this already equals the pending row's: existingResumeMismatch refused otherwise.
    resourcePrefix: input.resourcePrefix,
    consoleUrl: buildUpdateConsoleUrl(input.region, input.stackName),
    changes: [
      { param: "DashboardPrincipalArn", value: hubArn },
      { param: "ExternalId", value: externalId },
    ],
    cli,
  };

  if (!pending) {
    await repo.create(tenantId, {
      accountId: input.accountId,
      label: input.label,
      roleArn: expectedRoleArn(input.accountId, input.resourcePrefix),
      externalId,
      region: input.region,
      resourcePrefix: input.resourcePrefix,
      // Unknown until something reads the live functions (Recheck does); null says so.
      enabledAgents: null,
      stackName: input.stackName,
      status: "pending",
    });
    // Only the branch that creates the connection records it, as in startOnboarding.
    await auditBestEffort(AUDIT_ACTIONS.accountConnected, () =>
      recordFor(g.ctx, AUDIT_ACTIONS.accountConnected, "success", target, {
        region: input.region,
        resourcePrefix: input.resourcePrefix,
        stackName: input.stackName,
        via: "existing_stack",
      }),
    );
  }

  return { ok: true, accountId: input.accountId, resumed: Boolean(pending), instructions };
}
