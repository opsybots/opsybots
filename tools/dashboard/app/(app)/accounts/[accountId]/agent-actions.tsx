// SPDX-License-Identifier: Apache-2.0
"use client";

import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { setAgentPaused } from "../actions";
import { useRunNow } from "@/lib/use-run-now";

export function AgentActions({
  accountId,
  agentId,
  paused,
  managerAvailable,
}: {
  accountId: string;
  agentId: string;
  paused: boolean;
  managerAvailable: boolean;
}) {
  const router = useRouter();
  const { isPending, start, runState, msg, setMsg, runNow } = useRunNow(accountId, agentId);
  const busy = runState === "running";
  const done = runState === "done";

  if (!managerAvailable) {
    return <span className="text-xs text-fg-muted">Update stack to manage</span>;
  }

  return (
    <div className="flex flex-col items-start gap-1.5">
      <div className="flex items-center gap-2">
        <Button variant="outline" size="sm" disabled={isPending || busy} onClick={() => runNow()}>
          {busy ? "Running…" : done ? "Done" : "Run now"}
        </Button>
        <Button
          variant="outline"
          size="sm"
          disabled={isPending}
          onClick={() =>
            start(async () => {
              setMsg(null);
              const r = await setAgentPaused(accountId, agentId, !paused);
              if (!r.ok) setMsg(r.message);
              else router.refresh();
            })
          }
        >
          {paused ? "Resume" : "Pause"}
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
