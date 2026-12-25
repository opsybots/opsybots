// SPDX-License-Identifier: Apache-2.0
import { cn } from "@/lib/utils";
import { STATUS_LABEL } from "@/lib/pillars";
import type { AgentStatus } from "@/lib/pillars";

// Full Tailwind class strings (not interpolated) so the JIT compiler keeps them.
const DOT: Record<AgentStatus, string> = {
  risk: "bg-status-risk",
  failed: "bg-status-risk",
  attention: "bg-status-attention",
  healthy: "bg-status-healthy",
  none: "bg-status-idle",
};

const PILL: Record<AgentStatus, string> = {
  risk: "bg-status-risk/10 text-status-risk ring-status-risk/25",
  failed: "bg-status-risk/10 text-status-risk ring-status-risk/25",
  attention: "bg-status-attention/10 text-status-attention ring-status-attention/25",
  healthy: "bg-status-healthy/10 text-status-healthy ring-status-healthy/25",
  none: "bg-status-idle/15 text-fg-faint ring-status-idle/30",
};

export function StatusDot({ status, className }: { status: AgentStatus; className?: string }) {
  return <span className={cn("inline-block h-2.5 w-2.5 rounded-full", DOT[status], className)} />;
}

export function StatusPill({ status, className }: { status: AgentStatus; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-full px-2 py-0.5 text-[0.625rem] font-semibold ring-1 ring-inset",
        PILL[status],
        className,
      )}
    >
      {STATUS_LABEL[status]}
    </span>
  );
}
