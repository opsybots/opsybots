// SPDX-License-Identifier: Apache-2.0
import { Suspense } from "react";
import { Card, CardBody } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorBanner } from "@/components/error-banner";
import { Breadcrumb } from "@/components/breadcrumb";
import { RunsFilterBar } from "@/components/runs-filter-bar";
import { RunsTable } from "@/components/runs-table";
import { listRunKeys, fetchRuns, AwsAccessError } from "@/lib/aws/s3";
import { agentDef } from "@/lib/pillars";
import { availableRegions, filterRuns, sortByStartedDesc } from "@/lib/runs";
import { resolveRequestContext } from "@/lib/tenancy/request-context";
import type { AgentRun } from "@/lib/schema/findings";

export const dynamic = "force-dynamic";
export const revalidate = 0;

interface PageProps {
  params: Promise<{ agent_id: string }>;
  searchParams: Promise<{ region?: string; status?: string }>;
}

export default async function RunsPage({ params, searchParams }: PageProps) {
  const { agent_id } = await params;
  const sp = await searchParams;
  const displayName = agentDef(agent_id).displayName;
  return (
    <div className="space-y-4">
      <Breadcrumb
        items={[
          { label: "Dashboard", href: "/" },
          { label: displayName, href: `/agents/${agent_id}` },
          { label: "Run history" },
        ]}
      />
      <Suspense fallback={<Skeleton className="h-64 rounded-xl" />}>
        <RunsBody agent_id={agent_id} region={sp.region} status={sp.status} />
      </Suspense>
    </div>
  );
}

async function RunsBody({
  agent_id,
  region,
  status,
}: {
  agent_id: string;
  region?: string;
  status?: string;
}) {
  const ctx = await resolveRequestContext();
  let runs: AgentRun[];
  try {
    const keys = await listRunKeys(agent_id, 200, ctx);
    runs = sortByStartedDesc(await fetchRuns(keys.map((k) => k.key), ctx));
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return <ErrorBanner resource={err.resource} code={err.code} message={err.message} origin={err.origin} />;
    }
    throw err;
  }

  if (runs.length === 0) {
    return (
      <Card>
        <CardBody className="text-center text-sm text-fg-muted">
          No runs yet for <code className="font-mono">{agent_id}</code>.
        </CardBody>
      </Card>
    );
  }

  const filtered = filterRuns(runs, { region, status });
  return (
    <section className="space-y-3">
      <div className="flex items-center gap-2 px-0.5">
        <h2 className="text-sm font-bold tracking-wide text-fg">Run history</h2>
        <span className="text-xs font-semibold text-fg-faint">{runs.length} runs</span>
      </div>
      <RunsFilterBar
        agent_id={agent_id}
        basePath={`/agents/${agent_id}/runs`}
        regions={availableRegions(runs)}
        activeRegion={region}
        activeStatus={status}
      />
      <RunsTable agent_id={agent_id} runs={filtered} />
    </section>
  );
}
