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
import { fleetVersionSummary, problemsFirst } from "@/lib/fleet/health";
import { anyKnownBehind } from "@/lib/fleet/upgrade-notice";
import { FOOTPRINT_TITLE } from "@/lib/footprint/title";
import { openInAccount } from "@/lib/multiaccount/select-action";
import { AccountHealthBadge, AccountStatusBadge } from "../account-badge";
import { OPERATIONAL_STATUS } from "../operational-status";
import { ROLE_RANK } from "@/lib/auth/roles";
import type { AgentHealthRow } from "@/lib/fleet/health";

/** One agent: what state it is in, when it last ran, when it runs, and what can be done about it. A
 *  block on a phone and a line on a wide screen. It was a table 473px wide, so on a phone every Run
 *  now and Pause button was off the edge. */
function AgentRow({
  row,
  accountId,
  oddVersion,
  canEdit,
  managerAvailable,
}: {
  row: AgentHealthRow;
  accountId: string;
  /** Its version, when most of the agents run another. */
  oddVersion: string | null;
  canEdit: boolean;
  managerAvailable: boolean;
}) {
  const status = OPERATIONAL_STATUS[row.operational];
  return (
    <li className="flex flex-wrap gap-x-4 gap-y-1.5 px-4 py-3 text-sm lg:grid lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1.3fr)_7.5rem_minmax(0,1.1fr)_9.5rem] lg:items-center">
      <div className="flex w-full min-w-0 flex-wrap items-baseline gap-x-1.5 lg:w-auto">
        {/* The agent page shows whichever account is selected, so opening it from here selects this
            one. It holds what a run could not check, and why. */}
        <form action={openInAccount}>
          <input type="hidden" name="accountId" value={accountId} />
          <input type="hidden" name="agentId" value={row.agentId} />
          <button type="submit" className="py-0.5 text-left font-medium text-fg hover:underline">
            {row.displayName}
          </button>
        </form>
        {oddVersion ? (
          <span className="rounded-sm bg-surface-2 px-1 font-mono text-[0.6875rem] text-fg-muted">
            {oddVersion}
          </span>
        ) : null}
      </div>
      <span className="flex items-baseline gap-1.5 text-fg-muted">
        <span className={`h-1.5 w-1.5 shrink-0 -translate-y-0.5 rounded-full ${status.dot}`} aria-hidden />
        {status.label}
      </span>
      <span className="whitespace-nowrap text-fg-muted">
        {row.lastRunAgeMs === null ? "Never run" : `Ran ${row.lastRunLabel}`}
      </span>
      <div className="w-full lg:w-auto">
        <ScheduleCell
          accountId={accountId}
          agentId={row.agentId}
          agentName={row.displayName}
          rules={row.rules}
          canEdit={canEdit && row.deployed}
          managerAvailable={managerAvailable}
        />
      </div>
      {row.deployed && canEdit ? (
        <AgentActions
          accountId={accountId}
          agentId={row.agentId}
          agentName={row.displayName}
          paused={row.paused}
          managerAvailable={managerAvailable}
        />
      ) : null}
      {row.lastError ? (
        <p className="line-clamp-2 w-full break-words text-xs text-fg-muted lg:col-span-full">{row.lastError}</p>
      ) : null}
    </li>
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
          className="inline-flex items-center gap-1 py-1 text-xs font-medium text-fg-muted hover:text-fg"
        >
          ← AWS Connections
        </Link>
        <div className="flex flex-wrap items-center gap-2.5">
          <h2 className="text-lg font-semibold text-fg">{summary.label}</h2>
          {health ? <AccountHealthBadge badge={health.badge} /> : <AccountStatusBadge status={summary.status} />}
        </div>
        <p className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-sm text-fg-muted">
          <span>
            <code className="text-xs">{summary.accountId}</code> · {summary.region}
          </span>
          {isAdmin ? (
            <Link
              href={`/accounts/${accountId}/footprint`}
              className="py-1 text-xs font-medium text-accent-text hover:underline"
            >
              {FOOTPRINT_TITLE} <span aria-hidden>→</span>
            </Link>
          ) : null}
        </p>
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
            <ul className="divide-y divide-line-subtle rounded-xl border border-line bg-surface shadow-xs">
              {problemsFirst(health.rows).map((r) => (
                <AgentRow
                  key={r.agentId}
                  row={r}
                  accountId={summary.accountId}
                  oddVersion={
                    fleet?.mixed && fleet.exceptions.includes(r.agentId)
                      ? (r.artifactVersion ?? "unknown")
                      : null
                  }
                  canEdit={canEdit}
                  managerAvailable={canManage ?? false}
                />
              ))}
            </ul>
          )
        ) : (
          <p className="text-sm text-fg-muted">
            {summary.status === "tearing_down"
              ? "Teardown in progress. Finish deleting the stack below, then Recheck."
              : "This account isn't connected, so its agents can't be read."}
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
