// SPDX-License-Identifier: Apache-2.0
import { Suspense } from "react";
import Link from "next/link";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorBanner } from "@/components/error-banner";
import { Breadcrumb } from "@/components/breadcrumb";
import { PracticeGroupCard } from "@/components/practices/practice-group";
import { PracticeFilter } from "@/components/practices/practice-filter";
import { PracticesUnavailable } from "@/components/practices/practices-unavailable";
import { PracticeRing, ARC_SWATCH } from "@/components/practice-ring";
import { everyPracticeUnchecked, groupPracticesByPillar } from "@/lib/practices";
import { buildPracticeCard } from "@/lib/practice-card";
import { filterPracticeRows, parsePracticeView, type PracticeView } from "@/lib/practice-filter";
import { outdatedAgentIds, outdatedVersion } from "@/lib/fleet/upgrade-notice";
import { LATEST_ARTIFACT_VERSION } from "@/lib/onboarding/launch-url";
import { loadLivePractices } from "@/lib/practices-load";
import { resolveRequestContext } from "@/lib/tenancy/request-context";
import { AwsAccessError } from "@/lib/aws/s3";

/** One line per view, because the empty state has to say which filter produced it. */
const EMPTY_COPY: Record<PracticeView, string> = {
  all: "No practices to show.",
  attention: "Nothing needs attention. The checks found no gaps, or you accepted them.",
  "in-place": "No practice has come back without a gap yet.",
};

export const dynamic = "force-dynamic";
export const revalidate = 0;

export default async function PracticesPage({
  searchParams,
}: {
  searchParams: Promise<{ only?: string }>;
}) {
  const view = parsePracticeView((await searchParams).only);
  return (
    <div className="space-y-4">
      {/* The breadcrumb's last item names the page and so does the top bar (titleForPath), so the
          card below carries no h1 of its own. Same shape as /findings. */}
      <Breadcrumb items={[{ label: "Dashboard", href: "/" }, { label: "Best Practices" }]} />
      <Suspense fallback={<PracticesSkeleton />}>
        <PracticesBody view={view} />
      </Suspense>
    </div>
  );
}

async function PracticesBody({ view }: { view: PracticeView }) {
  const ctx = await resolveRequestContext();
  let rows;
  let views;
  try {
    // Full tier, like /findings: the live suppression overlay needs finding_id and resource.ids
    // to evaluate a partial suppression. The Overview's Best Practices card reads the SAME loader
    // at the SAME tier, so the two surfaces cannot disagree after a suppression change (spec
    // 2026-09-08-dashboard-ux-refresh-design.md section 9). Do not fork this back into a
    // page-local derivation.
    ({ rows, views } = await loadLivePractices(ctx));
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return <ErrorBanner resource={err.resource} code={err.code} message={err.message} origin={err.origin} />;
    }
    throw err;
  }

  // Which agents are KNOWN to be behind, so the not-yet-reporting page can name the version and a
  // check absent from every plan can say WHY. Reuses the views already loaded, so it costs no extra
  // AWS call.
  const outdated = outdatedAgentIds(views, LATEST_ARTIFACT_VERSION);

  if (everyPracticeUnchecked(rows)) {
    const behind =
      outdated.size > 0
        ? { latest: LATEST_ARTIFACT_VERSION, current: outdatedVersion(views, LATEST_ARTIFACT_VERSION) }
        : null;
    return <PracticesUnavailable behind={behind} />;
  }

  // Built from the COMPLETE set, always. Deriving it from the filtered rows would make the header
  // describe the filter rather than the account, which is the bug /findings had to fix by routing
  // its counts through a histogram over the whole set.
  const card = buildPracticeCard(rows);
  const groups = groupPracticesByPillar(filterPracticeRows(rows, view));

  return (
    <div className="space-y-4">
      <section className="rounded-2xl border border-line bg-surface p-5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            {/* Phase 4's components verbatim. "This page and the Overview card visibly measure the
                same thing" (spec section 2) is literal: same ring, same legend, same rows out of
                the same loadLivePractices. */}
            <PracticeRing arcs={card.arcs} checked={card.checked} />
            <ul className="space-y-1.5">
              {card.arcs.map((a) => (
                <li key={a.key} className="flex items-center gap-2 text-xs text-fg-muted">
                  <span className={`h-2 w-2 shrink-0 rounded-full ${ARC_SWATCH[a.key]}`} />
                  {a.label}
                </li>
              ))}
            </ul>
          </div>
          <PracticeFilter
            active={view}
            counts={{
              all: rows.length,
              attention: filterPracticeRows(rows, "attention").length,
              "in-place": filterPracticeRows(rows, "in-place").length,
            }}
          />
        </div>
        {card.notVerified > 0 || card.notChecked > 0 ? (
          <p className="mt-3 flex flex-wrap gap-x-4 text-xs text-fg-muted">
            {card.notVerified > 0 ? (
              <Link href="/practices?only=gaps" className="hover:underline">
                {card.notVerified} could not be verified
              </Link>
            ) : null}
            {card.notChecked > 0 ? <span>{card.notChecked} not checked</span> : null}
          </p>
        ) : null}
      </section>
      {groups.length === 0 ? (
        <section className="rounded-2xl border border-line bg-surface p-5 text-center text-sm text-fg-muted shadow-xs">
          {EMPTY_COPY[view]}
        </section>
      ) : (
        groups.map((group) => (
          <PracticeGroupCard
            key={group.pillarId}
            group={group}
            outdatedAgents={outdated}
            view={view}
          />
        ))
      )}
    </div>
  );
}

function PracticesSkeleton() {
  return (
    <div className="space-y-4">
      <Skeleton className="h-20 rounded-2xl" />
      {Array.from({ length: 3 }).map((_, i) => (
        <Skeleton key={i} className="h-52 rounded-2xl" />
      ))}
    </div>
  );
}
