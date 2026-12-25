// SPDX-License-Identifier: Apache-2.0
"use client";

import { Button } from "@/components/ui/button";
import { useRegenerateReport } from "@/lib/use-regenerate-report";

export function RegenerateReportButton({ accountId, label }: { accountId: string; label: string }) {
  const { isPending, state, msg, regenerate } = useRegenerateReport(accountId);
  const running = state === "running";
  return (
    <div className="flex flex-col items-end gap-1">
      <Button size="sm" disabled={isPending || running} onClick={() => regenerate()}>
        {running ? "Generating…" : label}
      </Button>
      {msg ? <span className="text-xs text-fg-muted">{msg}</span> : null}
    </div>
  );
}
