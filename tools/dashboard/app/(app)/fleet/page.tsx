// SPDX-License-Identifier: Apache-2.0
import { Suspense } from "react";
import { Skeleton } from "@/components/ui/skeleton";
import { FleetAgentGrid } from "./agent-grid";
import { FleetScheduleRollup } from "./schedule-rollup";

export const dynamic = "force-dynamic";
export const revalidate = 0;

export default function FleetPage() {
  return (
    <div className="space-y-8">
      <div>
        <h2 className="text-lg font-bold tracking-tight text-fg">Fleet</h2>
        <p className="mt-1 text-sm text-fg-muted">
          What is watching this account, what it found, and when it runs.
        </p>
      </div>

      <Suspense fallback={<AgentGridSkeleton />}>
        <FleetAgentGrid />
      </Suspense>

      <Suspense fallback={<ScheduleSkeleton />}>
        <FleetScheduleRollup />
      </Suspense>
    </div>
  );
}

function AgentGridSkeleton() {
  return (
    <div className="space-y-3">
      <Skeleton className="h-5 w-16" />
      <div className="flex flex-wrap gap-2">
        {Array.from({ length: 6 }).map((_, i) => (
          <Skeleton key={i} className="h-8 w-24 rounded-full" />
        ))}
      </div>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {Array.from({ length: 6 }).map((_, i) => (
          <Skeleton key={i} className="h-24 rounded-2xl" />
        ))}
      </div>
    </div>
  );
}

function ScheduleSkeleton() {
  return (
    <div className="space-y-3">
      <Skeleton className="h-5 w-24" />
      <Skeleton className="h-52 rounded-2xl" />
    </div>
  );
}
