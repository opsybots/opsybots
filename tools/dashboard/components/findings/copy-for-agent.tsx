// SPDX-License-Identifier: Apache-2.0
"use client";

import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { CopyLabel } from "@/components/findings/copy-label";
import { useCopy, type CopyState } from "@/components/findings/copy-state";
import { appPath } from "@/lib/front-door";

interface CopyForAgentProps {
  text: string;
  /** The agent's display name, or null to promise nothing about its next run. */
  clearsAfter: string | null;
  /** More buttons for the same row. */
  children?: ReactNode;
}

/** No hooks, so a test can call it as a plain function. */
export function CopyForAgentView({
  state,
  text,
  clearsAfter,
  children,
  onCopy,
}: CopyForAgentProps & { state: CopyState; onCopy: () => void }) {
  const copied = state === "copied";
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <Button onClick={onCopy}>
          <CopyLabel copied={copied}>Copy for your agent</CopyLabel>
        </Button>
        {children}
        <a
          className="inline-flex min-h-6 items-center text-xs text-accent-text hover:underline"
          href={appPath("/settings/agent-access")}
        >
          Or connect your agent
        </a>
      </div>
      {/* One block, so the empty live region adds no gap. */}
      <div className="max-w-[27rem] text-xs">
        {/* Always rendered: a screen reader misses a live region that arrives with its message. */}
        <div aria-live="polite">
          {copied ? <span className="sr-only">Copied</span> : null}
          {state === "refused" ? (
            <p className="text-fg">
              Your browser did not allow the copy. Select this text and copy it.
            </p>
          ) : null}
        </div>
        {state !== "refused" ? (
          <p className="text-fg-muted">
            {"The copy includes resource names and your account ID." +
              (clearsAfter ? ` Once fixed, this clears after the next ${clearsAfter} run.` : "")}
          </p>
        ) : null}
      </div>
      {state === "refused" ? (
        <Textarea
          readOnly
          value={text}
          rows={10}
          aria-label="Text to copy for your agent"
          onFocus={(e) => e.currentTarget.select()}
          className="font-mono text-xs"
        />
      ) : null}
    </div>
  );
}

export function CopyForAgent(props: CopyForAgentProps) {
  const [state, onCopy] = useCopy(props.text);
  return <CopyForAgentView {...props} state={state} onCopy={onCopy} />;
}
