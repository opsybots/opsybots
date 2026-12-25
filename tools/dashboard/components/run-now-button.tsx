// SPDX-License-Identifier: Apache-2.0
"use client";

import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { useRunNow } from "@/lib/use-run-now";

export function RunNowButton({ accountId, agentId }: { accountId: string; agentId: string }) {
  const router = useRouter();
  const { isPending, runState, msg, runNow } = useRunNow(accountId, agentId);
  const busy = runState === "running";
  const done = runState === "done";

  return (
    <div className="flex flex-col items-start gap-1">
      <div className="flex items-center gap-2">
        <Button size="sm" disabled={isPending || busy} onClick={() => runNow()}>
          {busy ? "Running…" : done ? "Done" : "Run now"}
        </Button>
      </div>
      {runState === "done" ? (
        <button
          onClick={() => router.refresh()}
          className="text-left text-xs font-medium text-accent-text underline"
        >
          New findings ready. Refresh
        </button>
      ) : null}
      {msg ? <span className="text-xs text-status-risk">{msg}</span> : null}
    </div>
  );
}
