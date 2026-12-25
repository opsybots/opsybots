// SPDX-License-Identifier: Apache-2.0
import type { AccountContext } from "@/lib/aws/client";
import type { AgentView } from "@/lib/pillars";
import type { ReportModel } from "@/lib/brief-compose";
import { resolveTenant } from "@/lib/tenancy/current-tenant";
import { getDb } from "@/lib/tenancy/db";
import { briefSaveBackoffActive } from "@/lib/brief-save-backoff";
import { jobsFunctionName } from "@/lib/aws/jobs-invoke";
import { canRegenerateReport, currentWeekStatus } from "@/lib/report-status";
import { ReportStatusStrip } from "@/components/report-status-strip";

/**
 * The current week's status strip for a connected account, and nothing for a context with no
 * account. Reads no AWS: `views` is the header tier the page already loaded, and
 * resolveTenant is request-memoized (loadShell already resolved it). One control-plane read, the
 * save-failure backoff (#657), so an absent report caused by failing saves says so instead of
 * promising one within minutes; a failed read falls back to the plain "missing" copy, because
 * this strip must never take the page down.
 */
export async function ReportStatusSection({
  ctx,
  views,
  snapshot,
}: {
  ctx: AccountContext;
  views: AgentView[];
  snapshot: ReportModel | null;
}) {
  if (!ctx.accountId) return null;
  const { role, tenantId } = await resolveTenant();
  const accountId = ctx.accountId;
  const saveFailed = await briefSaveBackoffActive(getDb(), tenantId, accountId).catch((err) => {
    console.error(`[reports] save backoff read failed (account=${accountId})`, err);
    return false;
  });
  const canRegenerate = canRegenerateReport({
    role,
    accountId: ctx.accountId,
    functionConfigured: jobsFunctionName() !== null,
  });
  return (
    <ReportStatusStrip
      status={currentWeekStatus(snapshot, views, { saveFailed })}
      accountId={ctx.accountId}
      canRegenerate={canRegenerate}
    />
  );
}
