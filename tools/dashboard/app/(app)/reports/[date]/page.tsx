// SPDX-License-Identifier: Apache-2.0
import { notFound } from "next/navigation";
import Link from "next/link";
import { loadShell } from "@/lib/load-views";
import { viewSourcesFor } from "@/lib/view-sources";
import { loadReportForDate } from "@/lib/report-history";
import { ReportView } from "@/components/report-view";
import { accountDisplayName } from "@/lib/account-name";
import { ErrorBanner } from "@/components/error-banner";
import { AwsAccessError } from "@/lib/aws/s3";
import type { AccountContext } from "@/lib/aws/client";
import type { AgentView } from "@/lib/pillars";
import type { ReportModel } from "@/lib/brief-compose";
import { weekStartOf } from "@/lib/week";
import { inferenceFindingFor } from "@/lib/fleet/inference-health";
import { BedrockAccessNotice } from "@/components/bedrock-access-notice";
import { ReportStatusSection } from "@/components/report-status-section";

export const dynamic = "force-dynamic";
export const revalidate = 0;

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

export default async function ReportDatePage({ params }: { params: Promise<{ date: string }> }) {
  const { date } = await params;
  if (!DATE_RE.test(date)) notFound();

  let model: ReportModel | null = null;
  let ctx: AccountContext | undefined;
  // The header tier, loaded ONLY for the current week of a connected account, where the status
  // strip compares the archived report against it. Past weeks load neither tier.
  let views: AgentView[] | null = null;
  try {
    const shell = await loadShell();
    ctx = shell.ctx;
    const currentWeek = weekStartOf(shell.now);
    if (date > currentWeek) notFound(); // no future weeks
    const sources = viewSourcesFor(ctx);
    // Every week, this one included, is read from the archive; nothing here generates.
    model = await loadReportForDate(ctx, date);
    if (date === currentWeek && ctx.accountId) {
      views = await sources.headers();
    }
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
    throw err; // re-throws Next's notFound signal too, so 404s propagate
  }
  if (!ctx) notFound();

  if (!model) {
    // This week, not generated yet: say so rather than generating inline (spec 4.1). The
    // Overview's Weekly Report button links here, so this must not 404.
    if (views) {
      return (
        <div className="space-y-4">
          <ReportStatusSection ctx={ctx} views={views} snapshot={null} />
          <Link href="/reports" className="text-sm font-medium text-accent-text underline">
            All reports
          </Link>
        </div>
      );
    }
    notFound();
  }
  // The brief half of the passive inference check, judged HERE because this is where a report is
  // already in hand. Fetching one for the account badge would be the AWS call that check refuses
  // to make. runStatuses is empty on purpose: this page knows nothing about the agent runs.
  const inference = inferenceFindingFor({
    accountRegion: ctx.region,
    runStatuses: [],
    briefModelId: model.modelId,
  });
  return (
    <div className="space-y-4">
      {inference ? (
        <div className="space-y-2">
          <BedrockAccessNotice cause={inference.cause} region={inference.region} />
          <p className="text-xs text-fg-muted">{inference.detail}</p>
        </div>
      ) : null}
      {views ? <ReportStatusSection ctx={ctx} views={views} snapshot={model} /> : null}
      <ReportView
        model={model}
        accountName={ctx.accountId ? accountDisplayName(ctx.label, ctx.accountId) : model.account.label}
        backHref="/reports"
      />
    </div>
  );
}
