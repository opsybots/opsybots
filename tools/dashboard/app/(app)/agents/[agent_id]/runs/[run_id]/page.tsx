// SPDX-License-Identifier: Apache-2.0
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorBanner } from "@/components/error-banner";
import { Breadcrumb } from "@/components/breadcrumb";
import { RunHeader } from "@/components/run-header";
import { FindingsList } from "@/components/findings-list";
import { AwsAccessError } from "@/lib/aws/s3";
import { resolveRequestContext } from "@/lib/tenancy/request-context";
import { hasRole, CAPABILITIES } from "@/lib/auth/rbac";
import { agentDef } from "@/lib/pillars";
import { fetchRunById } from "@/lib/agent-runs";
import { aggregateFindings } from "@/lib/all-findings";
import { projectSlim } from "@/lib/findings-slice";
import { SuppressFromFindingProvider } from "@/components/suppressions/suppress-from-finding";
import { getCallerIdentity } from "@/lib/aws/sts";
import { defaultAddedBy } from "@/lib/suppressions";
import { gatherSuppressions } from "@/lib/findings-source";
import { overlaySuppressions } from "@/lib/suppression-overlay";
import { todayIso } from "@/lib/format";

export const dynamic = "force-dynamic";
export const revalidate = 0;

interface PageProps {
  params: Promise<{ agent_id: string; run_id: string }>;
}

export default async function RunDetailPage({ params }: PageProps) {
  const { agent_id, run_id } = await params;
  const displayName = agentDef(agent_id).displayName;
  return (
    <div className="space-y-4">
      <Breadcrumb
        items={[
          { label: "Dashboard", href: "/" },
          { label: displayName, href: `/agents/${agent_id}` },
          { label: "Run" },
        ]}
      />
      <Suspense fallback={<RunSkeleton />}>
        <RunDetail agent_id={agent_id} run_id={run_id} displayName={displayName} />
      </Suspense>
    </div>
  );
}

async function RunDetail({
  agent_id,
  run_id,
  displayName,
}: {
  agent_id: string;
  run_id: string;
  displayName: string;
}) {
  const ctx = await resolveRequestContext();
  let run;
  try {
    run = await fetchRunById(agent_id, run_id, ctx);
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return <ErrorBanner resource={err.resource} code={err.code} message={err.message} origin={err.origin} />;
    }
    throw err;
  }
  if (!run) notFound();

  const suppressions = (await gatherSuppressions([agent_id], ctx))[agent_id] ?? null;
  const overlaid = overlaySuppressions(
    aggregateFindings([{ agentId: agent_id, run }]),
    () => suppressions,
    todayIso(),
  );
  const list = <FindingsList findings={overlaid.map(projectSlim)} agentId={agent_id} singleRun />;
  // Without the provider a viewer gets no per-finding Suppress button.
  const canSuppress = await hasRole(CAPABILITIES.suppress);
  const id = canSuppress ? await getCallerIdentity(ctx) : null;

  return (
    <div className="space-y-4">
      <RunHeader agentId={agent_id} run={run} displayName={displayName} canSuppress={canSuppress} />
      {id !== null ? (
        <SuppressFromFindingProvider accountId={ctx.accountId} defaultAddedBy={defaultAddedBy(id)}>
          {list}
        </SuppressFromFindingProvider>
      ) : (
        list
      )}
    </div>
  );
}

function RunSkeleton() {
  return (
    <div className="space-y-4">
      <Skeleton className="h-32 rounded-xl" />
      <Skeleton className="h-64 rounded-xl" />
    </div>
  );
}
