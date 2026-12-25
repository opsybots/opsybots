// SPDX-License-Identifier: Apache-2.0
"use client";

import { useCallback } from "react";
import { useRouter, useSearchParams, usePathname } from "next/navigation";
import { cn } from "@/lib/utils";
import { StatusDot } from "@/components/status-indicator";
import { AgentCard } from "@/components/agent-card";
import { filterByPillar, type AgentView, type PillarChip } from "@/lib/pillars";
import { AgentsHeading } from "@/components/agents-heading";

function Chip({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={cn(
        "inline-flex items-center gap-2 rounded-full border px-3.5 py-1.5 text-xs font-semibold transition-colors",
        active
          ? "border-accent bg-accent/10 text-fg shadow-xs ring-1 ring-accent"
          : "border-line bg-surface text-fg-muted hover:border-accent/40 hover:text-fg",
      )}
    >
      {children}
    </button>
  );
}

/**
 * The route a pillar chip navigates to: the pathname the explorer is CURRENTLY mounted at, with
 * `pillar` set or cleared and every other query param preserved.
 *
 * Pure and exported because the pathname is the part that regresses. This component is mounted at
 * /fleet, and a hardcoded "/agents" here sends a filter click through `redirect("/fleet")`, which
 * drops the query string and silently loses the filter. There is no DOM in this test environment,
 * so pinning the click target means pinning it here rather than through a rendered button.
 */
export function pillarFilterHref(
  pathname: string,
  params: URLSearchParams,
  id: string | null,
): string {
  const next = new URLSearchParams(params);
  if (id) next.set("pillar", id);
  else next.delete("pillar");
  const qs = next.toString();
  return qs ? `${pathname}?${qs}` : pathname;
}

export function AgentsExplorer({
  views,
  chips,
  nowMs,
  cadences,
}: {
  views: AgentView[];
  chips: PillarChip[];
  nowMs: number;
  cadences?: Record<string, string>;
}) {
  const router = useRouter();
  const params = useSearchParams();
  // Not hardcoded to /agents: this component is also mounted at /fleet (FleetAgentGrid), and a
  // hardcoded path here would leave a pillar filter click there navigating to /agents?pillar=..,
  // which is now a redirect back to /fleet that drops the query string, silently losing the filter.
  const pathname = usePathname();
  const raw = params.get("pillar");
  const active = chips.some((c) => c.id === raw) ? raw : null;

  const select = useCallback(
    (id: string | null) => {
      router.replace(pillarFilterHref(pathname, params, id), { scroll: false });
    },
    [params, router, pathname],
  );

  const filtered = filterByPillar(views, active);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2" aria-label="Filter agents by pillar" role="group">
        <Chip active={active === null} onClick={() => select(null)}>
          All
          <span className="font-medium text-fg-faint">{views.length}</span>
        </Chip>
        {chips.map((c) => (
          <Chip key={c.id} active={active === c.id} onClick={() => select(active === c.id ? null : c.id)}>
            <StatusDot status={c.status} className="h-2 w-2" />
            {c.label}
          </Chip>
        ))}
      </div>

      <div className="flex items-baseline px-0.5">
        <AgentsHeading />
        <span className="ml-2 text-xs font-semibold text-fg-faint">
          {active ? `${filtered.length} of ${views.length}` : `${views.length} active`}
        </span>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {filtered.map((v) => (
          <AgentCard key={v.agentId} view={v} nowMs={nowMs} cadence={cadences?.[v.agentId]} />
        ))}
      </div>
    </div>
  );
}
