// SPDX-License-Identifier: Apache-2.0
"use client";

import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { useRunNow, type UseRunNow } from "@/lib/use-run-now";

export function RunNowButton({ accountId, agentId }: { accountId: string; agentId: string }) {
  const run = useRunNow(accountId, agentId);
  return (
    <div className="flex flex-col items-start gap-1">
      <Button size="sm" disabled={isRunning(run)} onClick={run.runNow}>
        {runLabel(run)}
      </Button>
      <RunNowStatus run={run} />
    </div>
  );
}

export const isRunning = (run: UseRunNow) => run.runState === "starting" || run.runState === "running";
export const runLabel = (run: UseRunNow) => (isRunning(run) ? "Running…" : "Run now");

/** What came of a run, announced when it changes. */
export function RunNowStatus({ run }: { run: UseRunNow }) {
  const router = useRouter();
  return (
    <div role="status" className="text-xs empty:hidden">
      {run.runState === "done" ? (
        <button
          onClick={() => router.refresh()}
          className="py-1 text-left font-medium text-accent-text underline"
        >
          Scan finished. Show the results
        </button>
      ) : null}
      {run.error ? <span className="text-status-risk">{run.error}</span> : null}
      {run.note ? <span className="text-fg-muted">{run.note}</span> : null}
    </div>
  );
}
