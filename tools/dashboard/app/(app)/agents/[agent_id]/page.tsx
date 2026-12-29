// SPDX-License-Identifier: Apache-2.0
import { Suspense } from "react";
import { Card, CardBody } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorBanner } from "@/components/error-banner";
import { Breadcrumb } from "@/components/breadcrumb";
import { AgentNoFindings } from "@/components/agent-no-findings";
import { AgentProfileCard } from "@/components/agent-profile-card";
import { FindingsExplorer } from "@/components/findings/findings-explorer";
import { SuppressFromFindingProvider } from "@/components/suppressions/suppress-from-finding";
import { AwsAccessError } from "@/lib/aws/s3";
import { loadAgentFull } from "@/lib/agent-runs";
import { agentDef, buildAgentView, representativeRun } from "@/lib/pillars";
import { aggregateFindings } from "@/lib/all-findings";
import { isInformational } from "@/lib/findings";
import { buildExplorerProps } from "@/lib/findings-explorer-props";
import { gatherSuppressions } from "@/lib/findings-source";
import { overlaySuppressions } from "@/lib/suppression-overlay";
import { getCallerIdentity } from "@/lib/aws/sts";
import { defaultAddedBy } from "@/lib/suppressions";
import { todayIso } from "@/lib/format";
import { resolveRunNowGate } from "@/lib/agent-run-now";
import { resolveRequestContext } from "@/lib/tenancy/request-context";
import { hasRole, CAPABILITIES } from "@/lib/auth/rbac";
import type { AgentRun } from "@/lib/schema/findings";
import type { LambdaState } from "@/lib/aws/lambda";
import type { ScheduleRule } from "@/lib/aws/eventbridge";
import { appPath } from "@/lib/front-door";

export const dynamic = "force-dynamic";
export const revalidate = 0;

interface PageProps {
  params: Promise<{ agent_id: string }>;
}

export default async function AgentPage({ params }: PageProps) {
  const { agent_id } = await params;
  const displayName = agentDef(agent_id).displayName;
  return (
    <div className="space-y-4">
      <Breadcrumb items={[{ label: "Dashboard", href: "/" }, { label: displayName }]} />
      <Suspense fallback={<AgentSkeleton />}>
        <AgentDetail agent_id={agent_id} />
      </Suspense>
    </div>
  );
}

async function AgentDetail({ agent_id }: { agent_id: string }) {
  const ctx = await resolveRequestContext();

  const gatePromise = resolveRunNowGate(ctx);
  const canSuppressPromise = hasRole(CAPABILITIES.suppress);

  let regionRuns: AgentRun[];
  let lambda: LambdaState;
  let schedules: ScheduleRule[];
  try {
    // The region-aware covering fetch (shared with every other roll-up surface via
    // lib/agent-runs.ts) rather than a hand-rolled read of the full window: reading the full
    // window here let this page disagree with Overview/`findings` when the deployed region set
    // changed, since those surfaces stop reading once the remaining regions are covered.
    const loaded = await loadAgentFull(agent_id, ctx);
    regionRuns = loaded.region_runs;
    lambda = loaded.lambda;
    schedules = loaded.schedules;
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return <ErrorBanner resource={err.resource} code={err.code} message={err.message} origin={err.origin} />;
    }
    throw err;
  }
  const latest = representativeRun(regionRuns);

  const [gate, canSuppress] = await Promise.all([gatePromise, canSuppressPromise]);

  const view = buildAgentView({
    agent_id,
    region_runs: regionRuns,
    lambda,
    schedules,
  });

  const card = (
    <AgentProfileCard
      view={view}
      canRunNow={gate.enabled}
      accountId={gate.accountId}
      canSuppress={canSuppress}
    />
  );

  if (!latest) {
    return (
      <div className="space-y-4">
        {card}
        <Card>
          <CardBody className="text-center text-sm text-fg-muted">
            No runs yet for <code className="font-mono">{agent_id}</code>.
          </CardBody>
        </Card>
      </div>
    );
  }

  let body: React.ReactNode;
  if (latest.run_status === "failure") {
    body = (
      <Card>
        <CardBody className="text-sm text-fg-muted">
          The most recent run failed. See{" "}
          <a href={appPath(`/agents/${agent_id}/runs`)} className="font-medium text-accent-text underline">
            run history
          </a>{" "}
          for details.
        </CardBody>
      </Card>
    );
  } else {
    const suppressions = (await gatherSuppressions([agent_id], ctx))[agent_id] ?? null;
    const findings = overlaySuppressions(
      aggregateFindings(view.regionRuns.map((run) => ({ agentId: agent_id, run }))),
      () => suppressions,
      todayIso(),
    );
    if (findings.length === 0) {
      body = (
        <AgentNoFindings agentId={agent_id} regionRuns={view.regionRuns} asOf={todayIso()} />
      );
    } else {
      const explorer = (
        <FindingsExplorer
          {...buildExplorerProps(findings)}
          accountId={ctx.accountId}
          asOf={view.aggregate.lastRunAt ?? latest.run_completed_at}
          agentId={agent_id}
          hideAgentCount
          alwaysShowRegion
          showInfoByDefault={findings.every(isInformational)}
        />
      );
      // Without the provider a viewer gets no per-finding Suppress button.
      if (canSuppress) {
        const id = await getCallerIdentity(ctx);
        body = (
          <SuppressFromFindingProvider accountId={ctx.accountId} defaultAddedBy={defaultAddedBy(id)}>
            {explorer}
          </SuppressFromFindingProvider>
        );
      } else {
        body = explorer;
      }
    }
  }

  return (
    <div className="space-y-4">
      {card}
      {body}
    </div>
  );
}

function AgentSkeleton() {
  return (
    <div className="space-y-4">
      <Skeleton className="h-40 rounded-xl" />
      <Skeleton className="h-64 rounded-xl" />
    </div>
  );
}
