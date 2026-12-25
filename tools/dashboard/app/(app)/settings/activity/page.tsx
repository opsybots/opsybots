// SPDX-License-Identifier: Apache-2.0
import { requireRole } from "@/lib/auth/rbac";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getAuditRepo } from "@/lib/audit/audit-repo";
import { buildActivityView, decodeCursor } from "@/lib/audit/activity-view";
import { isOutcome, isCategory, one } from "@/lib/audit/activity-query";
import { Select } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { appPath } from "@/lib/front-door";
import { activityExportHref, activityOlderHref } from "@/lib/audit/activity-links";

const PAGE_SIZE = 50;

export default async function ActivityPage({
  searchParams,
}: {
  searchParams: Promise<{
    outcome?: string | string[];
    category?: string | string[];
    actor?: string | string[];
    before?: string | string[];
  }>;
}) {
  await requireRole("admin");
  const { tenantId } = await resolveTenant();
  const sp = await searchParams;

  const outcomeParam = one(sp.outcome);
  const categoryParam = one(sp.category);
  const actorParam = one(sp.actor)?.trim();
  const beforeParam = one(sp.before);

  const outcome = isOutcome(outcomeParam) ? outcomeParam : undefined;
  const category = isCategory(categoryParam) ? categoryParam : undefined;
  const actorEmail = actorParam ? actorParam : undefined;
  // A malformed or stale `before` (hand-edited, truncated, or resubmitted after the row aged out)
  // must not 500 the page: decodeCursor returns null for anything it cannot parse, and that falls
  // back to no cursor (first page) rather than reaching drizzle's timestamp mapper or a uuid
  // column comparison with a bad value.
  const before = beforeParam ? (decodeCursor(beforeParam) ?? undefined) : undefined;

  // The view lists every untenanted sign-in attempt too, because one whose email matched no user is
  // otherwise visible to nobody, and keeps each event's source IP through the view's "operator"
  // scope: with one organization the admin is the operator of their own install, so the reason a
  // "tenant" scope strips it (a member may belong to other workspaces) cannot arise. Together these
  // let an admin see password guessing against the install. The export route passes the same
  // three values, so the page and the file an admin hands an auditor agree.
  const rows = await getAuditRepo().listForTenantWithAuth(tenantId, {
    limit: PAGE_SIZE,
    before,
    outcome,
    category,
    actorEmail,
    includeUntenanted: true,
  });

  const view = buildActivityView(rows, { limit: PAGE_SIZE, scope: "operator" });

  // The active filters, so "Older activity" carries them forward instead of resetting the view.
  const filterParams = new URLSearchParams();
  if (outcomeParam) filterParams.set("outcome", outcomeParam);
  if (categoryParam) filterParams.set("category", categoryParam);
  if (actorParam) filterParams.set("actor", actorParam);

  const olderHref = view.nextCursor ? activityOlderHref(filterParams, view.nextCursor) : null;

  const hasActiveFilter = Boolean(outcomeParam || categoryParam || actorParam);

  // The export carries the SAME outcome/category/actor filters as this page (deliberately not
  // `before`: the export is the complete matching set from the top, not the next page from
  // wherever the admin has paginated to).
  const exportQuery = filterParams.toString();
  const exportHref = activityExportHref(exportQuery);

  return (
    <div className="space-y-6">
      <header className="space-y-1 border-b border-line pb-5">
        <div className="flex items-baseline justify-between gap-4">
          <h2 className="text-base font-semibold text-fg">Activity</h2>
          <a href={exportHref} className="text-sm text-accent-text hover:underline">
            Export CSV
          </a>
        </div>
        <p className="max-w-prose text-sm text-fg-muted">
          Who changed what in this workspace, and when. Kept for one year and never edited.
        </p>
        <p className="max-w-prose text-sm text-fg-muted">
          Includes sign-in attempts for addresses that match no member, and the IP address each
          event came from.
        </p>
      </header>

      <form
        method="get"
        className="flex flex-wrap items-end gap-3 rounded-xl border border-line bg-surface p-4"
      >
        <div className="flex flex-col gap-1">
          <Label htmlFor="activity-category">Category</Label>
          <Select id="activity-category" name="category" defaultValue={categoryParam ?? ""} className="w-36">
            <option value="">All</option>
            <option value="access">Access</option>
            <option value="posture">Posture</option>
          </Select>
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor="activity-outcome">Outcome</Label>
          <Select id="activity-outcome" name="outcome" defaultValue={outcomeParam ?? ""} className="w-36">
            <option value="">All</option>
            <option value="success">Success</option>
            <option value="denied">Denied</option>
            <option value="failed">Failed</option>
          </Select>
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor="activity-actor">Actor email</Label>
          <Input
            id="activity-actor"
            type="text"
            name="actor"
            defaultValue={actorParam ?? ""}
            placeholder="name@example.com"
            className="w-56"
          />
        </div>
        <Button type="submit" variant="outline">
          Filter
        </Button>
        {hasActiveFilter ? (
          <a href={appPath("/settings/activity")} className="text-sm text-accent-text hover:underline">
            Clear filters
          </a>
        ) : null}
      </form>

      {view.rows.length === 0 ? (
        <p className="text-sm text-fg-muted">
          {hasActiveFilter ? "No activity matches these filters." : "No activity recorded yet."}
        </p>
      ) : (
        <ul className="divide-y divide-line rounded-xl border border-line bg-surface">
          {view.rows.map((r) => (
            <li key={r.id} className="flex items-baseline justify-between gap-4 px-4 py-3">
              <span className="min-w-0 text-sm text-fg">{r.summary}</span>
              {/* Only an event that recorded an IP carries one; the rest render nothing here. */}
              {r.sourceIp ? (
                <span className="ml-auto shrink-0 font-mono text-xs text-fg-muted">{r.sourceIp}</span>
              ) : null}
              <time
                dateTime={r.createdAt.toISOString()}
                className="shrink-0 text-xs tabular-nums text-fg-muted"
              >
                {r.createdAt.toISOString().replace("T", " ").slice(0, 16)} UTC
              </time>
            </li>
          ))}
        </ul>
      )}

      {olderHref ? (
        <a href={olderHref} className="inline-block text-sm text-accent-text hover:underline">
          Older activity
        </a>
      ) : null}
    </div>
  );
}
