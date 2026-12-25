// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { notFound } from "next/navigation";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { getAccountHealth } from "@/lib/fleet/account-health";
import { getSlackChannelsRepo } from "@/lib/tenancy/slack-channels-repo";
import { channelsOnlyFor, channelsTicking } from "@/lib/reports/slack-plan";
import { logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import { ErrorBanner } from "@/components/error-banner";
import { AwsAccessError } from "@/lib/aws/errors";
import { InferenceNotice } from "./inference-notice";
import { buildTeardownConsoleUrl, buildDeleteStackCli } from "@/lib/onboarding/teardown-url";
import { ManageArea } from "./manage-area";
import { isStackManaged } from "@/lib/onboarding/stack-managed";
import { ownStack, dashboardStackConsoleUrl } from "@/lib/updates/dashboard-stack";
import { LATEST_ARTIFACT_VERSION } from "@/lib/onboarding/launch-url";
import { managerAvailable } from "@/lib/fleet/manager-context";
import { ScheduleCell } from "./schedule-cell";
import { AgentActions } from "./agent-actions";
import { fleetVersionSummary } from "@/lib/fleet/health";
import { anyKnownBehind } from "@/lib/fleet/upgrade-notice";
import { OPERATIONAL_STATUS } from "../operational-status";
import { ROLE_RANK } from "@/lib/auth/roles";
import type { AgentHealthRow } from "@/lib/fleet/health";

const STATUS_TONE: Record<string, string> = {
  active: "bg-emerald-500",
  pending: "bg-amber-500",
  tearing_down: "bg-red-500",
  disconnecting: "bg-red-500",
  disabled: "bg-slate-400",
};

function AccountStatusBadge({ status }: { status: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-line px-2 py-0.5 text-xs font-medium text-fg-muted">
      <span className={`h-1.5 w-1.5 rounded-full ${STATUS_TONE[status] ?? "bg-slate-400"}`} aria-hidden />
      {status}
    </span>
  );
}

/** Last-scan cell. One run per agent: nothing is split by tier any more (#359). */
function LastScanCell({ row }: { row: AgentHealthRow }) {
  return (
    <>
      {row.lastRunLabel}
      {row.lastError ? <span className="text-status-risk"> · {row.lastError}</span> : null}
    </>
  );
}

function AgentStatusCell({ row }: { row: AgentHealthRow }) {
  const s = OPERATIONAL_STATUS[row.operational];
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-fg-muted">
      <span className={`h-1.5 w-1.5 rounded-full ${s.dot}`} aria-hidden />
      {s.label}
    </span>
  );
}

export default async function AccountDetailPage({
  params,
}: {
  params: Promise<{ accountId: string }>;
}) {
  const { accountId } = await params;
  const { tenantId, role, scope } = await resolveTenant();
  const repo = getAccountsRepo();

  const summary = (await repo.listSummariesForTenant(tenantId, scope)).find(
    (s) => s.accountId === accountId,
  );
  // notFound, NOT Forbidden: a 403 confirms this account exists inside the tenant, which is
  // exactly the fact scope exists to hide. Applies to every route taking an accountId.
  if (!summary) notFound();

  const isAdmin = role === "admin";
  const canEdit = ROLE_RANK[role] >= ROLE_RANK.editor;

  let account;
  let health;
  let canManage;
  let teardownInfo;
  try {
    account =
      summary.status === "active" ? await repo.getForTenant(tenantId, accountId, scope) : null;
    health = account ? await getAccountHealth(account) : null;
    canManage = account ? await managerAvailable(account) : false;
    // Admin-gated, not just rendering-gated: getForTeardown KMS-decrypts the connection's
    // ExternalId, so it must not run on behalf of a viewer or editor even though nothing derived
    // from it reaches their client today (ManageArea below returns null for non-admins). See #541.
    teardownInfo =
      isAdmin && summary.status === "tearing_down"
        ? await repo.getForTeardown(tenantId, accountId)
        : null;
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return <ErrorBanner resource={err.resource} code={err.code} message={err.message} origin={err.origin} />;
    }
    throw err;
  }

  // Known to be behind only: Settings, Updates calls an account it cannot read "Couldn't check", so
  // the update line must not claim one is part of the update (the version badge below still counts
  // an unreadable version as an upgrade, #362).
  // The dashboard's own stack runs this account's agents, so the page points at that stack. The
  // stack's id and region are this install's own; with no region the link cannot be built.
  const own = ownStack();
  const stackManaged = isStackManaged(summary)
    ? { consoleUrl: own.region === null ? null : dashboardStackConsoleUrl(own.region, own.stackId) }
    : null;
  // Only the teardown panel says these, and only an admin of an account no stack runs sees it. A
  // failed read leaves them out rather than take the page down: an admin may be here to pause agents
  // or finish a teardown.
  let slackChannelsLeft: string[] = [];
  let slackChannelsTicked: string[] = [];
  if (isAdmin && !stackManaged) {
    try {
      const channels = await getSlackChannelsRepo().list(tenantId);
      slackChannelsLeft = channelsOnlyFor(channels, accountId);
      slackChannelsTicked = channelsTicking(channels, accountId);
    } catch (err) {
      logOpsInfo(OPS_EVENTS.slackNoticeFailed, {
        where: "teardown",
        error: err instanceof Error ? err.name : "unknown",
      });
    }
  }
  const knownBehind = health ? anyKnownBehind(health.rows, LATEST_ARTIFACT_VERSION) : false;

  const fleet = health && health.rows.length > 0 ? fleetVersionSummary(health.rows) : null;

  const initialLinks =
    teardownInfo && teardownInfo.stackName
      ? {
          consoleUrl: buildTeardownConsoleUrl(teardownInfo.region, teardownInfo.stackName),
          cli: buildDeleteStackCli(teardownInfo.region, teardownInfo.stackName),
        }
      : null;

  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <Link
          href="/accounts"
          className="inline-flex items-center gap-1 text-xs font-medium text-fg-muted hover:text-fg"
        >
          ← AWS Connections
        </Link>
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-lg font-semibold text-fg">{summary.label}</h1>
          <code className="rounded-sm bg-surface-2 px-1.5 py-0.5 text-xs text-fg-muted">
            {summary.accountId}
          </code>
          <AccountStatusBadge status={summary.status} />
          {isAdmin ? (
            <Link
              href={`/accounts/${accountId}/footprint`}
              className="text-xs font-medium text-fg-muted underline hover:text-fg"
            >
              What we have in this account
            </Link>
          ) : null}
        </div>
        <p className="text-sm text-fg-muted">{summary.region}</p>
      </div>

      {health?.inference ? (
        <InferenceNotice accountId={accountId} finding={health.inference} canRecheck={isAdmin} />
      ) : null}

      <section className="space-y-2">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-sm font-medium text-fg-muted">Agents</h2>
          {fleet && fleet.version ? (
            <span className="text-xs text-fg-muted">
              {`${fleet.mixed ? "Most agents on" : "All agents on"} ${fleet.version}${
                fleet.upgradeAvailable ? " · upgrade available" : ""
              }`}
            </span>
          ) : null}
        </div>
        {health ? (
          health.rows.length === 0 ? (
            <p className="text-sm text-fg-muted">No agents discovered for this account.</p>
          ) : (
            <div className="overflow-x-auto rounded-xl border border-line bg-surface shadow-xs">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-line-subtle bg-surface-2 text-left text-xs font-medium text-fg-muted">
                    <th scope="col" className="px-4 py-2.5">Agent</th>
                    <th scope="col" className="px-3 py-2.5">Status</th>
                    <th scope="col" className="px-3 py-2.5">Last scan</th>
                    <th scope="col" className="px-3 py-2.5">Schedule</th>
                    <th scope="col" className="px-3 py-2.5">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {health.rows.map((r) => (
                    <tr key={r.agentId} className="border-t border-line-subtle align-top">
                      <td className="px-4 py-3 font-medium text-fg">
                        {r.displayName}
                        {fleet?.mixed && fleet.exceptions.includes(r.agentId) ? (
                          <span className="ml-1.5 rounded-sm bg-surface-2 px-1 font-mono text-[0.625rem] text-fg-muted">
                            {r.artifactVersion ?? "unknown"}
                          </span>
                        ) : null}
                      </td>
                      <td className="px-3 py-3">
                        <AgentStatusCell row={r} />
                      </td>
                      <td className="px-3 py-3 text-fg-muted">
                        <LastScanCell row={r} />
                      </td>
                      <td className="px-3 py-3">
                        <ScheduleCell
                          accountId={summary.accountId}
                          agentId={r.agentId}
                          rules={r.rules}
                          canEdit={canEdit && r.deployed}
                          managerAvailable={canManage}
                        />
                      </td>
                      <td className="px-3 py-3">
                        {r.deployed && canEdit ? (
                          <AgentActions
                            accountId={summary.accountId}
                            agentId={r.agentId}
                            paused={r.paused}
                            managerAvailable={canManage}
                          />
                        ) : (
                          <span className="text-fg-muted">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        ) : (
          <p className="text-sm text-fg-muted">
            {summary.status === "tearing_down"
              ? "Teardown in progress. Finish deleting the stack below, then Recheck."
              : "This account is not active; agent health is unavailable."}
          </p>
        )}
      </section>

      <ManageArea
        stackManaged={stackManaged}
        accountId={summary.accountId}
        label={summary.label}
        isAdmin={isAdmin}
        status={summary.status}
        knownBehind={knownBehind}
        deployedConfig={health?.deployedConfig ?? null}
        initialLinks={initialLinks}
        slackChannelsLeft={slackChannelsLeft}
        slackChannelsTicked={slackChannelsTicked}
      />
    </div>
  );
}
