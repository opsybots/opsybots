// SPDX-License-Identifier: Apache-2.0
import "server-only";
import type { AccountContext } from "@/lib/aws/client";
import type { ReportModel } from "@/lib/brief-compose";
import { getAccountsRepo } from "@/lib/tenancy/accounts-repo";
import { contextForAccount } from "@/lib/multiaccount/context";
import { liveReportArchive } from "@/lib/aws/report-archive";

/** Build a cross-account read context for one connected account, or null if it is gone. */
export async function loadReportContext(
  tenantId: string,
  accountId: string,
): Promise<AccountContext | null> {
  const row = await getAccountsRepo().getSweepRow(tenantId, accountId);
  if (!row) return null;
  return contextForAccount({
    accountId: row.accountId,
    label: row.accountId,
    roleArn: row.roleArn,
    externalId: row.externalId,
    region: row.region,
    resourcePrefix: row.resourcePrefix,
    bucket: row.bucket ?? undefined,
  });
}

/** Read a week's report from the account's S3 archive. Shared by the email + Slack delivery deps. */
export async function liveGetWeekSnapshot(
  tenantId: string,
  accountId: string,
  week: string,
): Promise<ReportModel | null> {
  const ctx = await loadReportContext(tenantId, accountId);
  if (!ctx) return null;
  return liveReportArchive.getReport(week, ctx);
}
