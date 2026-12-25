// SPDX-License-Identifier: Apache-2.0
import { statusCopy, type CurrentWeekStatus } from "@/lib/report-status";
import { RegenerateReportButton } from "@/components/regenerate-report-button";

const TONE: Record<CurrentWeekStatus["kind"], string> = {
  current: "border-line",
  stale: "border-accent/30",
  missing: "border-accent/30",
  degraded: "border-status-attention/40",
  unsaved: "border-status-attention/40",
};

/** This week's report status, with the Regenerate control when the viewer may use it (spec 4.1). */
export function ReportStatusStrip({
  status,
  accountId,
  canRegenerate,
}: {
  status: CurrentWeekStatus;
  accountId: string;
  canRegenerate: boolean;
}) {
  const { text, action } = statusCopy(status);
  return (
    <div
      data-report-status={status.kind}
      className={`flex flex-wrap items-center gap-3 rounded-xl border ${TONE[status.kind]} bg-surface px-4 py-3 text-sm`}
    >
      <p className="text-fg-muted">{text}</p>
      {action && canRegenerate ? (
        <div className="ml-auto">
          <RegenerateReportButton accountId={accountId} label={action} />
        </div>
      ) : null}
    </div>
  );
}
