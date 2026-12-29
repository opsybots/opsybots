// SPDX-License-Identifier: Apache-2.0
import { Suspense } from "react";
import Link from "next/link";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorBanner } from "@/components/error-banner";
import { GettingStarted } from "@/components/getting-started";
import { ReportList } from "@/components/report-list";
import { FindingsTrendChart } from "@/components/findings-trend";
import { ReportStatusSection } from "@/components/report-status-section";
import { loadShell } from "@/lib/load-views";
import { viewSourcesFor } from "@/lib/view-sources";
import { loadReportsPage } from "@/lib/report-history";
import { loadGettingStarted } from "@/lib/getting-started-load";
import { AwsAccessError } from "@/lib/aws/s3";

export const dynamic = "force-dynamic";
export const revalidate = 0;

export default async function ReportsPage({
  searchParams,
}: {
  searchParams: Promise<{ before?: string }>;
}) {
  const { before } = await searchParams;
  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-lg font-bold tracking-tight text-fg">Reports</h2>
        <p className="mt-1 text-sm text-fg-muted">What was open in this account each week, and what to do about it.</p>
      </div>
      <Suspense fallback={<ReportsSkeleton />}>
        <ReportsBody before={before} />
      </Suspense>
    </div>
  );
}

async function ReportsBody({ before }: { before?: string }) {
  try {
    const { ctx, tenantId, now } = await loadShell();
    // The header tier decides whether there is anything to show. The report list, the chart and
    // this week's snapshot all come from ONE archive listing, and nothing on this page generates
    // a brief (the reports read-only and Regenerate spec, 4.1).
    const sources = viewSourcesFor(ctx);
    const views = await sources.headers();

    if (views.length === 0) {
      const gettingStarted = await loadGettingStarted(tenantId, false);
      return gettingStarted ? <GettingStarted view={gettingStarted} /> : null;
    }

    const page = await loadReportsPage(ctx, now, { before });
    return (
      <div className="space-y-5">
        {/* First page only, like the chart: "Load older" is history, and this week is not on it. */}
        {!before ? <ReportStatusSection ctx={ctx} views={views} snapshot={page.current} /> : null}
        {page.trend ? <FindingsTrendChart trend={page.trend} /> : null}
        <ReportList items={page.items} />
        {page.nextBefore && (
          <div className="flex justify-center">
            <Link
              href={`/reports?before=${page.nextBefore}`}
              className="rounded-lg border border-line bg-surface px-4 py-2 text-sm font-medium text-fg-muted transition-colors hover:border-accent/40 hover:text-fg"
            >
              Load older
            </Link>
          </div>
        )}
      </div>
    );
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return (
        <ErrorBanner
          resource={err.resource}
          code={err.code}
          message={err.message}
          origin={err.origin}
        />
      );
    }
    throw err;
  }
}

function ReportsSkeleton() {
  return (
    <div className="space-y-5">
      <Skeleton className="h-12 rounded-xl" />
      <Skeleton className="h-72 rounded-xl" />
      <Skeleton className="h-96 rounded-xl" />
    </div>
  );
}
