// SPDX-License-Identifier: Apache-2.0
import { Suspense } from "react";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorBanner } from "@/components/error-banner";
import { WeeklyBrief } from "@/components/weekly-brief";
import { BestPracticesSection } from "./best-practices-section";
import { ExecutiveSection } from "./executive-section";
import { SlackNotice } from "./slack-notice";
import { ExecutiveOverview } from "@/components/executive-overview";
import { PillarGrid } from "@/components/pillar-grid";
import { GettingStarted } from "@/components/getting-started";
import { overallPosture, rollupPillars } from "@/lib/pillars";
import { buildPillarCards } from "@/lib/pillar-cards";
import { buildBrief } from "@/lib/brief";
import { loadOverviewBrief } from "@/lib/brief-ensure";
import { buildStance } from "@/lib/stance";
import { loadTenantViews } from "@/lib/load-views";
import { loadGettingStarted } from "@/lib/getting-started-load";
import { AwsAccessError } from "@/lib/aws/s3";

export const dynamic = "force-dynamic";
export const revalidate = 0;

export default function OverviewPage() {
  return (
    <>
      {/* Its own boundary, so the page never waits for it. */}
      <Suspense fallback={null}>
        <SlackNotice />
      </Suspense>
      <Suspense fallback={<OverviewSkeleton />}>
        <OverviewBody />
      </Suspense>
    </>
  );
}

export async function OverviewBody() {
  let ctx;
  let tenantId;
  let views;
  let now;
  try {
    ({ ctx, tenantId, views, now } = await loadTenantViews());
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return <ErrorBanner resource={err.resource} code={err.code} message={err.message} origin={err.origin} />;
    }
    throw err;
  }

  // Local dev escape hatch (HIDE_GETTING_STARTED=1 in .env.development.local) so the
  // derived onboarding card does not sit on top of the work. Unset in every real
  // deployment, so customers still see it.
  const gettingStarted =
    process.env.HIDE_GETTING_STARTED === "1"
      ? null
      : await loadGettingStarted(tenantId, views.length > 0);

  if (views.length === 0) {
    return gettingStarted ? <GettingStarted view={gettingStarted} /> : null;
  }

  const pillars = rollupPillars(views);
  const brief = buildBrief(views, now);
  const overview = await loadOverviewBrief(tenantId, ctx, views, now);
  const stance = buildStance(views, now);
  const cards = buildPillarCards(pillars, now);
  const executive = {
    cards,
    overview,
    fallbackVerdict: `${overallPosture(pillars).headline}.`,
  };

  // Both modes render and CSS hides one (globals.css, `data-mode`), so switching is instant and
  // needs no request. The two share every header-tier value computed above and the one full-tier
  // practices read (`loadOverviewPractices`, request-cached), each behind its own boundary.
  return (
    <div className="space-y-5">
      {gettingStarted ? <GettingStarted view={gettingStarted} /> : null}
      <div className="executive-only">
        {/* The fallback is the whole Executive view with its practice lines still loading, so
            everything but those lines paints from the header tier at once. */}
        <Suspense fallback={<ExecutiveOverview {...executive} practices="loading" />}>
          <ExecutiveSection {...executive} />
        </Suspense>
      </div>
      <div className="technical-only space-y-5">
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <WeeklyBrief overview={overview} fallback={brief} />
          </div>
          {/* Its own boundary, deliberately: this is the page's only full-tier read (spec
              section 9), so the brief and the pillar grid paint immediately and the card streams
              in behind them. Do not hoist its load into OverviewBody. */}
          <Suspense fallback={<Skeleton className="h-96 rounded-2xl" />}>
            <BestPracticesSection stance={stance} />
          </Suspense>
        </div>
        <PillarGrid
          cards={cards}
          agentCount={views.length}
          findingsCount={views.reduce((sum, v) => sum + v.aggregate.findingsCount, 0)}
        />
      </div>
    </div>
  );
}

function OverviewSkeleton() {
  return (
    <>
      <div className="executive-only space-y-6">
        <Skeleton className="h-44 rounded-2xl" />
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 min-[87.5rem]:grid-cols-5">
          {Array.from({ length: 5 }).map((_, i) => (
            <Skeleton key={i} className="h-56 rounded-2xl" />
          ))}
        </div>
      </div>
      <TechnicalSkeleton />
    </>
  );
}

function TechnicalSkeleton() {
  return (
    <div className="technical-only space-y-5">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Skeleton className="h-36 rounded-2xl lg:col-span-2" />
        <Skeleton className="h-96 rounded-2xl" />
      </div>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
        {Array.from({ length: 6 }).map((_, i) => (
          <Skeleton key={i} className="h-44 rounded-2xl" />
        ))}
      </div>
    </div>
  );
}
