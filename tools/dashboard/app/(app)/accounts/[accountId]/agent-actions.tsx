// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { RunNowStatus, isRunning, runLabel } from "@/components/run-now-button";
import { setAgentPaused } from "../actions";
import { useRunNow } from "@/lib/use-run-now";

export function AgentActions({
  accountId,
  agentId,
  agentName,
  paused,
  managerAvailable,
}: {
  accountId: string;
  agentId: string;
  agentName: string;
  paused: boolean;
  managerAvailable: boolean;
}) {
  const router = useRouter();
  const run = useRunNow(accountId, agentId);
  const [pausing, start] = useTransition();
  const [pauseError, setPauseError] = useState<string | null>(null);

  if (!managerAvailable) {
    return <span className="text-xs text-fg-muted">Update stack to manage</span>;
  }

  // The agent's name follows the visible words, for whoever hears ten "Run now" buttons in a row.
  const of = <span className="sr-only"> {agentName}</span>;
  return (
    <div className="flex flex-col items-start gap-1.5 lg:items-end">
      <div className="flex items-center gap-2">
        <Button variant="outline" size="sm" className="whitespace-nowrap" disabled={isRunning(run)} onClick={run.runNow}>
          {runLabel(run)}
          {of}
        </Button>
        <Button
          variant="outline"
          size="sm"
          disabled={pausing}
          onClick={() =>
            start(async () => {
              setPauseError(null);
              const r = await setAgentPaused(accountId, agentId, !paused);
              if (!r.ok) setPauseError(r.message);
              else router.refresh();
            })
          }
        >
          {paused ? "Resume" : "Pause"}
          {of}
        </Button>
      </div>
      <RunNowStatus run={run} />
      {pauseError ? (
        <span role="status" className="text-xs text-status-risk">
          {pauseError}
        </span>
      ) : null}
    </div>
  );
}
