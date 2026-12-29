// SPDX-License-Identifier: Apache-2.0
import { Suspense } from "react";
import { Card, CardBody } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { ErrorBanner } from "@/components/error-banner";
import { Breadcrumb } from "@/components/breadcrumb";
import { FindingsExplorer } from "@/components/findings/findings-explorer";
import { IdScopeBanner } from "@/components/findings/id-scope-banner";
import { SuppressFromFindingProvider } from "@/components/suppressions/suppress-from-finding";
import { gatherLatestFindings, gatherSuppressions } from "@/lib/findings-source";
import { overlaySuppressions } from "@/lib/suppression-overlay";
import { todayIso } from "@/lib/format";
import { resolveRequestContext } from "@/lib/tenancy/request-context";
import { hasRole, CAPABILITIES } from "@/lib/auth/rbac";
import { aggregateFindings, latestCompletedAt } from "@/lib/all-findings";
import { buildExplorerProps } from "@/lib/findings-explorer-props";
import { AwsAccessError } from "@/lib/aws/s3";
import { getCallerIdentity } from "@/lib/aws/sts";
import { defaultAddedBy } from "@/lib/suppressions";
import { findingsForPractice } from "@/lib/practices";
import { findingsByIds } from "@/lib/all-findings";
import { cappedScopeNote, parseFindingIds, parseFindingIdsTotal } from "@/lib/brief-actions";
import { PRACTICES } from "@/lib/practices.generated";
import { appPath } from "@/lib/front-door";

export const dynamic = "force-dynamic";
export const revalidate = 0;

export default async function FindingsPage({
  searchParams,
}: {
  searchParams: Promise<{ practice?: string; ids?: string; total?: string }>;
}) {
  const params = await searchParams;
  const practiceId = params.practice;
  // Ranked actions, and an agent's link to one finding, land here as ?ids=<a,b>. Parsed at the
  // boundary, capped there, so nothing downstream has to re-validate a hand-edited URL.
  const findingIds = parseFindingIds(params.ids);
  // A group too large for one link also carries its true size (#789), so the banner can say the
  // link held only the first ids instead of presenting them as the whole action.
  const cappedNote = cappedScopeNote(findingIds.length, parseFindingIdsTotal(params.total, findingIds.length));
  return (
    <div className="space-y-4">
      <Breadcrumb items={[{ label: "Dashboard", href: "/" }, { label: "All findings" }]} />
      <Suspense fallback={<FindingsSkeleton />}>
        <FindingsBody practiceId={practiceId} findingIds={findingIds} cappedNote={cappedNote} />
      </Suspense>
    </div>
  );
}

async function FindingsBody({
  practiceId,
  findingIds,
  cappedNote,
}: {
  practiceId?: string;
  findingIds: string[];
  cappedNote: string | null;
}) {
  const ctx = await resolveRequestContext();
  let runs;
  try {
    runs = await gatherLatestFindings(ctx);
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return <ErrorBanner resource={err.resource} code={err.code} message={err.message} origin={err.origin} />;
    }
    throw err;
  }

  const agentIds = [...new Set(runs.map((r) => r.agentId))];
  const suppressionsByAgent = await gatherSuppressions(agentIds, ctx);
  const complete = overlaySuppressions(
    aggregateFindings(runs),
    (fnd) => suppressionsByAgent[fnd.agentId] ?? null,
    todayIso(),
  );
  if (complete.length === 0) {
    return (
      <Card>
        <CardBody className="text-center text-sm text-fg-muted">
          No findings yet. Once an agent completes its first scan, what it finds shows up here.
        </CardBody>
      </Card>
    );
  }

  // The evidence link from a practice row (components/practices/practice-row.tsx) lands here as
  // `?practice=<id>`. Scope BEFORE buildExplorerProps, the same way /agents/[agent_id] scopes to
  // one agent, so the histogram, the summary bar and the capped row list all derive from the one
  // already-scoped array and can never disagree. A stale or unrecognized id resolves to nothing
  // (see findingsForPractice), never to the unscoped set.
  // ids wins over practice when both are present: the more specific scope is the one the reader
  // clicked. They compose rather than one silently overriding the other, and only ONE banner
  // renders, so the page never claims two filters it is not applying.
  const scoped = findingIds.length
    ? findingsByIds(complete, findingIds)
    : practiceId
      ? findingsForPractice(complete, practiceId)
      : complete;
  const practiceLabel = practiceId
    ? (PRACTICES.find((p) => p.id === practiceId)?.label ?? practiceId)
    : null;

  const explorer = (
    <FindingsExplorer
      {...buildExplorerProps(scoped)}
      accountId={ctx.accountId}
      asOf={latestCompletedAt(runs)}
      showExport
      practiceId={practiceId}
      findingIds={findingIds}
      showInfoByDefault={findingIds.length > 0 || Boolean(practiceId)}
    />
  );
  const body = (
    <div className="space-y-4">
      {findingIds.length ? (
        <IdScopeBanner count={scoped.length} cappedNote={cappedNote} />
      ) : practiceLabel ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line bg-surface-2/40 px-3 py-2 text-xs text-fg-muted">
          <span>
            Filtered to the findings behind:{" "}
            <span className="font-medium text-fg">{practiceLabel}</span>
          </span>
          <a href={appPath("/findings")} className="font-medium text-accent-text hover:underline">
            Clear
          </a>
        </div>
      ) : null}
      {explorer}
    </div>
  );

  // No provider for a viewer → SuppressAction renders nothing, so the per-finding
  // Suppress button never appears. The suppressed badge and "Show suppressed" filter
  // stay: those are read-only, and the overlay is for every role.
  if (!(await hasRole(CAPABILITIES.suppress))) return body;

  const id = await getCallerIdentity(ctx);
  return (
    <SuppressFromFindingProvider accountId={ctx.accountId} defaultAddedBy={defaultAddedBy(id)}>
      {body}
    </SuppressFromFindingProvider>
  );
}

function FindingsSkeleton() {
  return (
    <div className="space-y-4">
      <Skeleton className="h-9 w-72 rounded-lg" />
      <Skeleton className="h-8 rounded-lg" />
      <Skeleton className="h-64 rounded-xl" />
    </div>
  );
}
