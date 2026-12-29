// SPDX-License-Identifier: Apache-2.0
"use server";

import { revalidatePath } from "next/cache";
import { requireRole } from "@/lib/auth/rbac";
import { Forbidden } from "@/lib/auth/errors";
import { requireTenantAccess } from "@/lib/entitlement/guard";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { isStackManaged, STACK_MANAGED_REFUSAL } from "@/lib/onboarding/stack-managed";
import { ConnectionName } from "@/lib/tenancy/connection-name";
import {
  probeConnection,
  liveProbeDeps,
  probeBedrockAccess,
  liveBedrockProbeDeps,
} from "@/lib/onboarding/verify";
import type { BedrockAccessCause } from "@/lib/aws/bedrock-access";
import {
  buildTeardownConsoleUrl,
  buildDeleteStackCli,
  teardownOutcome,
} from "@/lib/onboarding/teardown-url";
import { contextForAccount } from "@/lib/multiaccount/context";
import { managerContextForAccount } from "@/lib/fleet/manager-context";
import { listRunKeys } from "@/lib/aws/s3";
import { invokeAgentAsync } from "@/lib/aws/lambda";
import {
  RUN_COOLDOWN_KEY_SCAN,
  RUN_COOLDOWN_MS,
  lastRunAt,
  recentKeys,
  runCooldownRemainingMs,
  hasNewerRun,
} from "@/lib/fleet/run-now";
import {
  listAgentSchedules,
  setRuleEnabled,
  putRuleSchedule,
} from "@/lib/aws/eventbridge";
import {
  retuneCron,
  isManagedRuleName,
  PRESETS,
  type SchedulePreset,
} from "@/lib/fleet/schedule";
import { getSchedulesRepo } from "@/lib/tenancy/schedules-repo";
import { buildUpdateConsoleUrl, buildUpgradeStackCli, buildDisconnectStackCli, buildReconfigureStackCli, disconnectChanges } from "@/lib/onboarding/update-url";
import { diffReconfigure, type ReconfigureForm } from "@/lib/fleet/reconfigure";
import { LATEST_ARTIFACT_VERSION, templateUrlFor } from "@/lib/onboarding/launch-url";
import { reconcileAccountSchedules } from "@/lib/fleet/reconcile-account";
import { getAccountHealth } from "@/lib/fleet/account-health";
import { getSlackChannelsRepo } from "@/lib/tenancy/slack-channels-repo";
import { channelsFor } from "@/lib/reports/slack-plan";
import { auditedGate, recordFor, auditBestEffort } from "@/lib/audit/gate";
import { AUDIT_ACTIONS, type AuditOutcome } from "@/lib/audit/actions";
import { agentTarget } from "@/lib/audit/agent-target";
import { isAgentId } from "@/lib/agent-ids";

/** Shown when a CloudFormation-managed action is requested but the account's stack name isn't on
 *  record (legacy rows predating the stack_name column). Fail loud — never guess a default name. */
const STACK_NAME_MISSING =
  "This account's CloudFormation stack name isn't on record, so it can't be managed automatically. Reconnect the account to record it.";

/** An agent id that is not on the roster: nothing in the interface sends one. */
const UNKNOWN_AGENT = { ok: false, message: "Unknown agent." } as const;

export type ConnectionState = "awaiting_stack" | "scanning" | "active" | "error";
export interface CheckResult {
  state: ConnectionState;
  message?: string;
}

/** Verify a pending account's connection; activate it once role + findings exist. */
export async function checkConnection(accountId: string): Promise<CheckResult> {
  await requireTenantAccess();
  // Plain requireRole, deliberately: the wizard calls this on an interval, so an auditing gate
  // would write a denial row every few seconds for a viewer sitting on the page (spec 7.2).
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) return { state: "error", message: "Admins only." };
    throw e; // NoAccessError → fail closed
  }

  const { tenantId, scope } = await resolveTenant();
  const repo = getAccountsRepo();
  const pending = await repo.getPendingForTenant(tenantId, accountId);
  if (!pending) {
    const active = await repo.getForTenant(tenantId, accountId, scope);
    return active
      ? { state: "active" }
      : { state: "error", message: "No pending onboarding for this account." };
  }

  const bucket = pending.bucket ?? `${pending.resourcePrefix}-agent-findings`;
  const probe = await probeConnection(
    { roleArn: pending.roleArn, externalId: pending.externalId, region: pending.region, bucket },
    liveProbeDeps,
  );
  if (probe.state === "wrong_region") {
    // The stack is in another Region than the pending row says (the quick-create link names ours,
    // but the console lets an admin switch before Create). Waiting cannot fix it. Deploying again
    // would collide with the stack already there: its name, reader role and bucket name are taken.
    // Connecting that stack in its real Region keeps its findings and history, so this message
    // never asks anyone to delete a stack.
    const there = probe.bucketRegion;
    return {
      state: "error",
      message: `The findings bucket for this connection is in ${there}, but the connection was set up for ${pending.region}. Remove the pending connection on the Accounts page, then connect again with Connect agents already deployed and the Region set to ${there}. That points the stack already in ${there} at this dashboard without deleting it.`,
    };
  }
  // The wizard doesn't model a transient probe failure — surface it as "still connecting".
  const state: ConnectionState = probe.state === "unknown" ? "scanning" : probe.state;
  if (state === "active") {
    await repo.activate(tenantId, accountId);
    revalidatePath("/accounts");
  }
  return { state };
}

export interface BedrockCheckResult {
  cause: BedrockAccessCause;
  /** The account's own region, so the caller can name it and link that Region's console. */
  region: string;
  message?: string;
}

/**
 * Ask Bedrock, once, whether it will accept this account's credentials.
 *
 * Called by the connect wizard the moment an account goes active, and by an explicit recheck
 * from /accounts. Never by the sweep: see the comment on probeBedrockAccess for the wall-clock
 * arithmetic that rules it out. Ongoing detection is passive instead (lib/fleet/inference-health).
 *
 * Plain requireRole rather than auditedGate, matching checkConnection: this changes nothing, and
 * the wizard fires it automatically rather than on a click, so an audit row would record the
 * page load rather than a decision.
 */
export async function checkBedrockAccess(accountId: string): Promise<BedrockCheckResult> {
  await requireTenantAccess();
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) return { cause: "ok", region: "", message: "Admins only." };
    throw e; // NoAccessError -> fail closed
  }

  const { tenantId, scope } = await resolveTenant();
  const repo = getAccountsRepo();
  // Active first: the wizard calls this immediately after checkConnection activated the row.
  const account =
    (await repo.getForTenant(tenantId, accountId, scope)) ??
    (await repo.getPendingForTenant(tenantId, accountId));
  if (!account) return { cause: "ok", region: "", message: "No such account." };

  const bucket = account.bucket ?? `${account.resourcePrefix}-agent-findings`;
  const cause = await probeBedrockAccess(
    { roleArn: account.roleArn, externalId: account.externalId, region: account.region, bucket },
    liveBedrockProbeDeps,
  );
  return { cause, region: account.region };
}

/**
 * The Slack channels this account's weekly brief will post to, or null when there is nothing to say:
 * not an admin, or no active account of this tenant's by that id. Plain requireRole for the same
 * reason as checkBedrockAccess.
 */
export async function slackChannelsFor(
  accountId: string,
): Promise<{ posting: string[]; notWorking: string[] } | null> {
  await requireTenantAccess();
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) return null;
    throw e; // NoAccessError -> fail closed
  }

  const { tenantId, scope } = await resolveTenant();
  // The options read decrypts nothing and lists only active accounts.
  const active = await getAccountsRepo().listOptionsForTenant(tenantId, scope);
  if (!active.some((a) => a.accountId === accountId)) return null;
  return channelsFor(await getSlackChannelsRepo().list(tenantId), accountId);
}

export type RenameResult = { ok: true } | { ok: false; message: string };

/**
 * Rename a connection. Purely a control-plane display label — it changes nothing in the
 * customer's AWS account and needs no stack update.
 */
export async function renameConnection(accountId: string, name: string): Promise<RenameResult> {
  await requireTenantAccess();
  const g = await auditedGate("admin", AUDIT_ACTIONS.accountRenamed, {
    type: "connected_account",
    id: accountId,
  });
  if (!g.ok) return { ok: false, message: "Renaming a connection requires an admin role." };

  const parsed = ConnectionName.safeParse(name);
  if (!parsed.success) {
    return { ok: false, message: "Enter a name of 1 to 100 characters." };
  }

  const tenantId = g.ctx.tenantId;
  const repo = getAccountsRepo();

  // Scope the write to a connection this tenant actually holds, rather than trusting the
  // account id from the client.
  const summary = (await repo.listSummariesForTenant(tenantId, g.ctx.scope)).find(
    (s) => s.accountId === accountId,
  );
  if (!summary) return { ok: false, message: "That connection no longer exists." };

  await repo.updateLabel(tenantId, accountId, parsed.data);
  await auditBestEffort(AUDIT_ACTIONS.accountRenamed, () =>
    recordFor(
      g.ctx,
      AUDIT_ACTIONS.accountRenamed,
      "success",
      { type: "connected_account", id: accountId, label: parsed.data },
      { from: summary.label, to: parsed.data },
    ),
  );
  revalidatePath(`/accounts/${accountId}`);
  revalidatePath("/accounts");
  revalidatePath("/", "layout"); // the top bar's account switcher shows the label
  return { ok: true };
}

/** Remove a connected account (or abandon a pending onboarding). */
export async function removePending(accountId: string): Promise<{ ok: boolean; message?: string }> {
  await requireTenantAccess();
  const g = await auditedGate("admin", AUDIT_ACTIONS.accountDisconnected, {
    type: "connected_account",
    id: accountId,
  });
  if (!g.ok) return { ok: false, message: "Admins only." };
  const tenantId = g.ctx.tenantId;
  const repo = getAccountsRepo();
  // Read the display name BEFORE the delete. The row is gone once remove() returns, so a record
  // that reached for the label afterwards could only name the account by its number.
  const summary = (await repo.listSummariesForTenant(tenantId, g.ctx.scope)).find(
    (s) => s.accountId === accountId,
  );
  await repo.remove(tenantId, accountId);
  // NOTHING is recorded when the tenant holds no such row. listSummariesForTenant has no status
  // filter, so a missing summary means this tenant has no connection with that id at all, which
  // means the tenant-scoped delete above removed nothing. Recording there would forge an
  // account.disconnected success, labelled with a caller-supplied id, in an append-only log we
  // show to customers, and any admin could mint one with a crafted POST. confirmTeardown and
  // confirmDisconnect take the same shape: nothing found, nothing recorded.
  if (summary) {
    await auditBestEffort(AUDIT_ACTIONS.accountDisconnected, () =>
      recordFor(
        g.ctx,
        AUDIT_ACTIONS.accountDisconnected,
        "success",
        { type: "connected_account", id: accountId, label: summary.label },
        { status: summary.status, via: "remove" },
      ),
    );
  }
  revalidatePath("/accounts");
  return { ok: true };
}

export type TeardownStart =
  | { ok: true; consoleUrl: string; cli: string; stackName: string }
  | { ok: false; message: string };

/** Begin teardown: mark the account tearing_down and return the stack-delete links. */
export async function startTeardown(accountId: string): Promise<TeardownStart> {
  await requireTenantAccess();
  // Plain requireRole, deliberately. This step marks the account tearing_down, a reversible
  // intermediate state that cancelTeardown puts back; the TERMINAL event, the one a reader of the
  // log cares about, is recorded once at confirmTeardown, when the stack is actually gone (spec
  // section 6). The v1 catalog has no event for the start step, so an audited gate here could only
  // file the denial under account.teardown_confirmed, and that row renders as "alice tore down
  // <account> (was denied)": a materially wrong statement of what was attempted, permanently, in a
  // log we show to customers. A denied viewer who goes on to probe confirmTeardown IS recorded
  // there, under a name that is true of it.
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) return { ok: false, message: "Admins only." };
    throw e;
  }
  const { tenantId } = await resolveTenant();
  const repo = getAccountsRepo();
  const t = await repo.getForTeardown(tenantId, accountId);
  if (!t) return { ok: false, message: "Account not found." };
  if (isStackManaged(t)) return { ok: false, message: STACK_MANAGED_REFUSAL };
  if (!t.stackName) return { ok: false, message: STACK_NAME_MISSING };
  await repo.markTearingDown(tenantId, accountId);
  revalidatePath("/accounts");
  revalidatePath(`/accounts/${accountId}`);
  return {
    ok: true,
    stackName: t.stackName,
    consoleUrl: buildTeardownConsoleUrl(t.region, t.stackName),
    cli: buildDeleteStackCli(t.region, t.stackName),
  };
}

export type TeardownCheck =
  | { state: "torn_down" }
  | { state: "still_present"; message: string }
  | { state: "error"; message: string };

/** Probe the account; if the reader role is gone (stack deleted), remove the row. */
export async function confirmTeardown(accountId: string): Promise<TeardownCheck> {
  await requireTenantAccess();
  const g = await auditedGate("admin", AUDIT_ACTIONS.accountTeardownConfirmed, {
    type: "connected_account",
    id: accountId,
  });
  if (!g.ok) return { state: "error", message: "Admins only." };
  const tenantId = g.ctx.tenantId;
  const repo = getAccountsRepo();
  const t = await repo.getForTeardown(tenantId, accountId);
  if (!t) return { state: "torn_down" }; // already gone
  if (isStackManaged(t)) return { state: "error", message: STACK_MANAGED_REFUSAL };

  const bucket = t.bucket ?? `${t.resourcePrefix}-agent-findings`;
  const { state } = await probeConnection(
    { roleArn: t.roleArn, externalId: t.externalId, region: t.region, bucket },
    liveProbeDeps,
  );
  if (teardownOutcome(state) === "torn_down") {
    await repo.remove(tenantId, accountId);
    // Recorded after the delete, from values read before it: the connection row is gone, and the
    // AWS account id is itself the durable identifier for what was torn down.
    await auditBestEffort(AUDIT_ACTIONS.accountTeardownConfirmed, () =>
      recordFor(
        g.ctx,
        AUDIT_ACTIONS.accountTeardownConfirmed,
        "success",
        { type: "connected_account", id: accountId },
        { region: t.region, stackName: t.stackName },
      ),
    );
    revalidatePath("/accounts");
    return { state: "torn_down" };
  }
  return { state: "still_present", message: "The agents are still there. Delete the stack, then recheck." };
}

/** Cancel an in-progress teardown (tearing_down → active). */
export async function cancelTeardown(accountId: string): Promise<{ ok: boolean; message?: string }> {
  await requireTenantAccess();
  // Plain requireRole, for the same reason as startTeardown: this reverses that step's status flip
  // and removes nothing, so there is no success to record (spec section 6), and the only name an
  // audited gate could file a denial under is account.teardown_confirmed, which would read as
  // "alice tore down <account> (was denied)" and describe the opposite of what was attempted.
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) return { ok: false, message: "Admins only." };
    throw e;
  }
  const { tenantId } = await resolveTenant();
  await getAccountsRepo().reactivate(tenantId, accountId);
  revalidatePath("/accounts");
  revalidatePath(`/accounts/${accountId}`);
  return { ok: true };
}

/** What to do when the role that runs and schedules agents could not be used. */
const RETRY_OR_UPDATE = "Try again, and if it keeps failing, update this account's OpsyBots stack.";

export type RunNowResult =
  | { ok: true; baselineKey: string | null }
  | { ok: false; message: string };

/**
 * Async-invoke one agent now (manager role). Editor-gated; cooldown is PER TIER for a
 * multi-tier agent, per agent otherwise.
 *
 * Per tier because the two are separate scans of different depth: having run the 10-check daily
 * pass and seen nothing is the most likely reason to want the 17-check full one, and a shared
 * cooldown would make the second button dead for ten minutes at exactly that moment. The daily
 * SCHEDULED run would do the same to a manual full scan for ten minutes after it fires.
 */
export async function triggerRun(
  accountId: string,
  agentId: string,
): Promise<RunNowResult> {
  await requireTenantAccess();
  const g = await auditedGate("editor", AUDIT_ACTIONS.agentRunTriggered, agentTarget(agentId));
  if (!g.ok) return { ok: false, message: "Editors only." };
  if (!isAgentId(agentId)) return UNKNOWN_AGENT;
  const tenantId = g.ctx.tenantId;
  const account = await getAccountsRepo().getForTenant(tenantId, accountId, g.ctx.scope);
  if (!account) return { ok: false, message: "Account is not active." };

  // Cooldown is derived from run-key timestamps. If the reader read fails transiently we fail
  // OPEN (lastAt=null → cooldown 0 → run allowed) — the worst case is one extra agent run,
  // which is the intended tiny blast radius of run-now.
  // Windowed but NOT cached: this must observe a run that appeared seconds ago, so it reads
  // live while still being spared a walk through every run ever written (see listRunKeys). The
  // cached wrapper is for the render path only.
  const ctx = contextForAccount(account);
  const keys = await listRunKeys(agentId, RUN_COOLDOWN_KEY_SCAN, ctx, { window: true }).catch(
    () => [],
  );
  const lastAt = lastRunAt(recentKeys(keys, Date.now(), RUN_COOLDOWN_MS));
  const remaining = runCooldownRemainingMs(lastAt, Date.now(), RUN_COOLDOWN_MS);
  if (remaining > 0) {
    return { ok: false, message: `This agent just ran. Try again in ${Math.ceil(remaining / 60_000)} min.` };
  }

  try {
    await invokeAgentAsync(agentId, managerContextForAccount(account), {});
  } catch {
    return { ok: false, message: `Couldn't start the run. ${RETRY_OR_UPDATE}` };
  }
  await auditBestEffort(AUDIT_ACTIONS.agentRunTriggered, () =>
    recordFor(
      g.ctx,
      AUDIT_ACTIONS.agentRunTriggered,
      "success",
      agentTarget(agentId, account.label),
      { accountId },
    ),
  );
  return { ok: true, baselineKey: keys[0]?.key ?? null };
}

/** Poll for a run newer than the pre-invoke baseline. Editor-gated; reader path. */
export async function pollForNewRun(
  accountId: string,
  agentId: string,
  baselineKey: string | null,
): Promise<{ newRun: boolean }> {
  await requireTenantAccess();
  // Plain requireRole, deliberately: this polls on an interval while a run is in flight (spec 7.2).
  try {
    await requireRole("editor");
  } catch (e) {
    if (e instanceof Forbidden) return { newRun: false };
    throw e;
  }
  if (!isAgentId(agentId)) return { newRun: false };
  const { tenantId, scope } = await resolveTenant();
  const account = await getAccountsRepo().getForTenant(tenantId, accountId, scope);
  if (!account) return { newRun: false };
  // Live read, same reasoning as startAgentRun above: a cached listing would report a finished
  // run as still running for the length of the TTL.
  const keys = await listRunKeys(agentId, 1, contextForAccount(account), { window: true }).catch(
    () => [],
  );
  return { newRun: hasNewerRun(baselineKey, keys[0]?.key ?? null) };
}

export type ScheduleResult = { ok: true } | { ok: false; message: string };

/** Pause/resume an agent by toggling all of its schedule rules. Editor-gated (manager role). */
export async function setAgentPaused(
  accountId: string,
  agentId: string,
  paused: boolean,
): Promise<ScheduleResult> {
  await requireTenantAccess();
  const action = paused ? AUDIT_ACTIONS.agentPaused : AUDIT_ACTIONS.agentResumed;
  const g = await auditedGate("editor", action, agentTarget(agentId));
  if (!g.ok) return { ok: false, message: "Editors only." };
  if (!isAgentId(agentId)) return UNKNOWN_AGENT;
  const tenantId = g.ctx.tenantId;
  const account = await getAccountsRepo().getForTenant(tenantId, accountId, g.ctx.scope);
  if (!account) return { ok: false, message: "Account is not active." };

  // Tracked, because a failed listing is swallowed into an empty array here and a listing that
  // matched no managed rule leaves the loop body unrun. In both cases NO EventBridge rule was
  // touched, so the agent is neither paused nor resumed, and both the person and the audit row have
  // to say so.
  let listed = true;
  const rules = await listAgentSchedules(agentId, contextForAccount(account)).catch(() => {
    listed = false;
    return [];
  });
  const mgr = managerContextForAccount(account);
  let toggled = 0;
  try {
    for (const r of rules) {
      if (!isManagedRuleName(r.name, account.resourcePrefix)) continue;
      await setRuleEnabled(r.name, !paused, mgr);
      toggled += 1;
      if (r.schedule_expression) {
        await getSchedulesRepo().upsert(tenantId, accountId, agentId, r.name, {
          scheduleExpression: r.schedule_expression,
          enabled: !paused,
        });
      }
    }
  } catch {
    return { ok: false, message: `Couldn't change the schedule. ${RETRY_OR_UPDATE}` };
  }
  const outcome: AuditOutcome = toggled > 0 ? "success" : "failed";
  const detail: Record<string, unknown> =
    toggled > 0
      ? { accountId, rules: toggled }
      : { accountId, reason: listed ? "no_managed_rules" : "schedule_listing_failed" };
  await auditBestEffort(action, () =>
    recordFor(g.ctx, action, outcome, agentTarget(agentId, account.label), detail),
  );
  if (toggled === 0) {
    return {
      ok: false,
      message: listed
        ? `This agent has no schedule in this account, so there was nothing to ${paused ? "pause" : "resume"}.`
        : `Couldn't read this agent's schedule, so it was not ${paused ? "paused" : "resumed"}. Try again.`,
    };
  }
  revalidatePath(`/accounts/${accountId}`);
  return { ok: true };
}

export type UpgradeStart =
  | {
      ok: true;
      consoleUrl: string;
      cli: string;
      templateUrl: string;
      latest: string;
      stackName: string;
    }
  | { ok: false; message: string };

/** Return the customer-executed upgrade links for an account's onboarding stack. */
export async function startUpgrade(accountId: string): Promise<UpgradeStart> {
  await requireTenantAccess();
  // Plain requireRole, deliberately. This reads config and returns links; nothing changes until the
  // customer applies the update in their own account, and the v1 catalog has no upgrade event
  // (spec section 6), so an audited gate here could only file the denial under a name that names a
  // different action. The whole upgrade flow is unaudited in v1: recheckUpgrade is a poll.
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) return { ok: false, message: "Admins only." };
    throw e;
  }
  const { tenantId } = await resolveTenant();
  const t = await getAccountsRepo().getForTeardown(tenantId, accountId);
  if (!t) return { ok: false, message: "Account not found." };
  if (isStackManaged(t)) return { ok: false, message: STACK_MANAGED_REFUSAL };
  if (!t.stackName) return { ok: false, message: STACK_NAME_MISSING };
  return {
    ok: true,
    latest: LATEST_ARTIFACT_VERSION,
    stackName: t.stackName,
    consoleUrl: buildUpdateConsoleUrl(t.region, t.stackName),
    cli: buildUpgradeStackCli(t.region, t.stackName, LATEST_ARTIFACT_VERSION),
    templateUrl: templateUrlFor(t.region, LATEST_ARTIFACT_VERSION),
  };
}

export type UpgradeRecheck =
  | { ok: true; current: boolean; reconciled: number }
  | { ok: false; message: string };

/** Re-read the deployed version after a customer-run update. If it now matches latest, fire an
 *  immediate schedule-reconcile so the update's schedule clobber heals at once (not on the 10-min sweep). */
export async function recheckUpgrade(accountId: string): Promise<UpgradeRecheck> {
  await requireTenantAccess();
  // Plain requireRole, deliberately: polled while the customer applies the update (spec 7.2).
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) return { ok: false, message: "Admins only." };
    throw e;
  }
  const { tenantId, scope } = await resolveTenant();
  const account = await getAccountsRepo().getForTenant(tenantId, accountId, scope);
  if (!account) return { ok: false, message: "Account is not active." };

  const health = await getAccountHealth(account);
  const current = health.rows.length > 0 && health.rows.every((r) => !r.upgradeAvailable);

  // Heal schedule drift now (best-effort).
  let reconciled = 0;
  try {
    reconciled = await reconcileAccountSchedules(tenantId, account);
  } catch {
    /* reconcile is best-effort; the background sweep will retry */
  }
  revalidatePath(`/accounts/${accountId}`);
  return { ok: true, current, reconciled };
}

export type DisconnectStart =
  | { ok: true; consoleUrl: string; cli: string; changes: { param: string; value: string }[] }
  | { ok: false; message: string };

/** Begin disconnect-keep-data: mark disconnecting; return the Deploy*=no stack-update links. */
export async function startDisconnect(accountId: string): Promise<DisconnectStart> {
  await requireTenantAccess();
  // Plain requireRole, the same call as startTeardown above and for the same reason: this marks
  // the account disconnecting, a reversible intermediate state cancelDisconnect puts back, and the
  // terminal event is recorded once at confirmDisconnect. account.disconnected is the only name in
  // the v1 catalog this step could use, and a denial filed under it reads as "alice disconnected
  // <account> (was denied)", which is not what was attempted.
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) return { ok: false, message: "Admins only." };
    throw e;
  }
  const { tenantId } = await resolveTenant();
  const repo = getAccountsRepo();
  const t = await repo.getForTeardown(tenantId, accountId);
  if (!t) return { ok: false, message: "Account not found." };
  if (isStackManaged(t)) return { ok: false, message: STACK_MANAGED_REFUSAL };
  if (t.status !== "active") return { ok: false, message: "Account is not active." };
  if (!t.stackName) return { ok: false, message: STACK_NAME_MISSING };
  await repo.markDisconnecting(tenantId, accountId);
  revalidatePath("/accounts");
  revalidatePath(`/accounts/${accountId}`);
  return {
    ok: true,
    consoleUrl: buildUpdateConsoleUrl(t.region, t.stackName),
    cli: buildDisconnectStackCli(t.region, t.stackName),
    changes: disconnectChanges(),
  };
}

export type DisconnectCheck =
  | { state: "disconnected" }
  | { state: "still_present"; message: string }
  | { state: "error"; message: string };

/** Probe whether the agent Lambdas are gone; if so, mark disabled (findings kept). */
export async function confirmDisconnect(accountId: string): Promise<DisconnectCheck> {
  await requireTenantAccess();
  const g = await auditedGate("admin", AUDIT_ACTIONS.accountDisconnected, {
    type: "connected_account",
    id: accountId,
  });
  if (!g.ok) return { state: "error", message: "Admins only." };
  const tenantId = g.ctx.tenantId;
  const repo = getAccountsRepo();
  const t = await repo.getForTeardown(tenantId, accountId);
  if (!t) return { state: "disconnected" };
  if (isStackManaged(t)) return { state: "error", message: STACK_MANAGED_REFUSAL };

  const bucket = t.bucket ?? `${t.resourcePrefix}-agent-findings`;
  const { state } = await probeConnection(
    { roleArn: t.roleArn, externalId: t.externalId, region: t.region, bucket },
    liveProbeDeps,
  );
  if (state === "awaiting_stack") {
    // Reader role not assumable — can't tell "agents removed" from "role broke". Don't mark disabled.
    return {
      state: "still_present",
      message: "Can't reach this account. Apply the update, or use Tear down if you deleted the stack, then recheck.",
    };
  }

  // Role is assumable → inspect Lambda health to confirm the agents are actually removed.
  const account = {
    accountId: t.accountId,
    label: t.accountId,
    roleArn: t.roleArn,
    externalId: t.externalId,
    region: t.region,
    resourcePrefix: t.resourcePrefix,
    bucket: t.bucket ?? undefined,
  };
  const health = await getAccountHealth(account);
  const agentsGone = health.rows.length === 0 || health.rows.every((r) => !r.deployed);
  if (agentsGone) {
    await repo.finishDisconnect(tenantId, accountId);
    await getSchedulesRepo().deleteForAccount(tenantId, accountId);
    await auditBestEffort(AUDIT_ACTIONS.accountDisconnected, () =>
      recordFor(
        g.ctx,
        AUDIT_ACTIONS.accountDisconnected,
        "success",
        { type: "connected_account", id: accountId },
        { region: t.region, findingsKept: true },
      ),
    );
    revalidatePath("/accounts");
    revalidatePath(`/accounts/${accountId}`);
    return { state: "disconnected" };
  }
  return { state: "still_present", message: "The agents are still there. Apply the update, then recheck." };
}

/** Cancel an in-progress disconnect (disconnecting → active). */
export async function cancelDisconnect(accountId: string): Promise<{ ok: boolean; message?: string }> {
  await requireTenantAccess();
  // Plain requireRole, matching cancelTeardown: this reverses startDisconnect's status flip and
  // disconnects nothing, so there is no success to record and no truthful name to file a denial
  // under.
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) return { ok: false, message: "Admins only." };
    throw e;
  }
  const { tenantId } = await resolveTenant();
  await getAccountsRepo().cancelDisconnecting(tenantId, accountId);
  revalidatePath("/accounts");
  revalidatePath(`/accounts/${accountId}`);
  return { ok: true };
}

/** Retune one rule's cadence to a preset, preserving its enabled/disabled state. Editor-gated. */
export async function setRuleCadence(
  accountId: string,
  agentId: string,
  ruleName: string,
  preset: SchedulePreset,
): Promise<ScheduleResult> {
  await requireTenantAccess();
  const g = await auditedGate("editor", AUDIT_ACTIONS.agentCadenceChanged, agentTarget(agentId));
  if (!g.ok) return { ok: false, message: "Editors only." };
  if (!isAgentId(agentId)) return UNKNOWN_AGENT;
  if (!(PRESETS as readonly string[]).includes(preset)) return { ok: false, message: "Unknown cadence." };

  const tenantId = g.ctx.tenantId;
  const account = await getAccountsRepo().getForTenant(tenantId, accountId, g.ctx.scope);
  if (!account) return { ok: false, message: "Account is not active." };
  if (!isManagedRuleName(ruleName, account.resourcePrefix)) {
    return { ok: false, message: "Unknown rule." };
  }

  const rules = await listAgentSchedules(agentId, contextForAccount(account)).catch(() => []);
  const target = rules.find((r) => r.name === ruleName);
  if (!target) return { ok: false, message: "Rule not found." };
  const state = target.state === "DISABLED" ? "DISABLED" : "ENABLED";

  let appliedExpr: string;
  try {
    const nextExpr = retuneCron(target.schedule_expression, preset);
    await putRuleSchedule(ruleName, nextExpr, state, managerContextForAccount(account));
    await getSchedulesRepo().upsert(tenantId, accountId, agentId, ruleName, {
      scheduleExpression: nextExpr,
      enabled: state === "ENABLED",
    });
    appliedExpr = nextExpr;
  } catch {
    return { ok: false, message: `Couldn't change the schedule. ${RETRY_OR_UPDATE}` };
  }
  await auditBestEffort(AUDIT_ACTIONS.agentCadenceChanged, () =>
    recordFor(
      g.ctx,
      AUDIT_ACTIONS.agentCadenceChanged,
      "success",
      agentTarget(agentId, account.label),
      { accountId, ruleName, preset, from: target.schedule_expression, to: appliedExpr },
    ),
  );
  revalidatePath(`/accounts/${accountId}`);
  return { ok: true };
}

export type ReconfigureStart =
  | {
      ok: true;
      consoleUrl: string;
      cli: string;
      humanDiff: string[];
      changes: { param: string; value: string }[];
    }
  | { ok: false; message: string };

/** Validate a desired reconfigure against live deployed config; return the customer-executed update links. */
export async function startReconfigure(
  accountId: string,
  form: ReconfigureForm,
): Promise<ReconfigureStart> {
  await requireTenantAccess();
  // Plain requireRole, deliberately, for the same reason as startUpgrade: this only diffs live
  // config and returns links, and the v1 catalog has no reconfigure event (spec section 6).
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) return { ok: false, message: "Admins only." };
    throw e;
  }
  const { tenantId, scope } = await resolveTenant();
  const repo = getAccountsRepo();
  const t = await repo.getForTeardown(tenantId, accountId);
  if (!t) return { ok: false, message: "Account not found." };
  if (isStackManaged(t)) return { ok: false, message: STACK_MANAGED_REFUSAL };
  if (t.status !== "active") return { ok: false, message: "Account is not active." };
  if (!t.stackName) return { ok: false, message: STACK_NAME_MISSING };

  const account = await repo.getForTenant(tenantId, accountId, scope);
  if (!account) return { ok: false, message: "Account is not active." };

  // Re-derive current config from LIVE health — never trust the client's snapshot.
  const health = await getAccountHealth(account);
  const diff = diffReconfigure(health.deployedConfig, form);
  if (!diff.ok) return { ok: false, message: diff.error };
  if (diff.noop) return { ok: false, message: "No changes to apply." };

  return {
    ok: true,
    consoleUrl: buildUpdateConsoleUrl(t.region, t.stackName),
    cli: buildReconfigureStackCli(t.region, t.stackName, diff.change),
    humanDiff: diff.humanDiff,
    changes: Object.entries(diff.change).map(([param, value]) => ({ param, value: value ?? "" })),
  };
}

export type ReconfigureRecheck =
  | { ok: true; agentIds: string[]; reconciled: number }
  | { ok: false; message: string };

/** After a customer-run reconfigure update: re-read live config, sync enabledAgents, clean orphan
 *  schedule rows for removed agents, and reconcile schedules (heal any stack-update clobber). */
export async function recheckReconfigure(accountId: string): Promise<ReconfigureRecheck> {
  await requireTenantAccess();
  // Plain requireRole, deliberately: polled while the customer applies the update (spec 7.2).
  try {
    await requireRole("admin");
  } catch (e) {
    if (e instanceof Forbidden) return { ok: false, message: "Admins only." };
    throw e;
  }
  const { tenantId, scope } = await resolveTenant();
  const repo = getAccountsRepo();
  const account = await repo.getForTenant(tenantId, accountId, scope);
  if (!account) return { ok: false, message: "Account is not active." };

  const health = await getAccountHealth(account);
  const agentIds = health.deployedConfig.agentIds;
  await repo.updateEnabledAgents(tenantId, accountId, agentIds);
  await getSchedulesRepo().deleteForAgentsNotIn(tenantId, accountId, agentIds);

  let reconciled = 0;
  try {
    reconciled = await reconcileAccountSchedules(tenantId, account);
  } catch {
    /* best-effort; the background sweep retries */
  }
  revalidatePath("/accounts");
  revalidatePath(`/accounts/${accountId}`);
  return { ok: true, agentIds, reconciled };
}
