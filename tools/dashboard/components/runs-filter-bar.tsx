// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { cn } from "@/lib/utils";

const STATUSES = ["success", "partial", "failure"] as const;

function Pill({
  href,
  active,
  children,
}: {
  href: string;
  active: boolean;
  children: React.ReactNode;
}) {
  return (
    <Link
      href={href}
      aria-current={active ? "true" : undefined}
      className={cn(
        "rounded-md px-2 py-0.5 font-medium transition-colors",
        active
          ? "bg-accent/10 text-accent-text ring-1 ring-inset ring-accent/25"
          : "text-fg-muted hover:bg-surface-2",
      )}
    >
      {children}
    </Link>
  );
}

function Group({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap items-center gap-1.5">
      <span className="text-fg-faint" aria-hidden="true">
        {label}
      </span>
      {children}
    </div>
  );
}

export function RunsFilterBar({
  agent_id,
  regions,
  activeRegion,
  activeStatus,
  basePath,
}: {
  agent_id: string;
  regions: string[];
  activeRegion?: string;
  activeStatus?: string;
  basePath?: string;
}) {
  const base = basePath ?? `/agents/${agent_id}`;
  // Tri-state per axis: undefined = keep current value, null = clear the param, string = set it.
  function buildHref(updates: { region?: string | null; status?: string | null }) {
    const sp = new URLSearchParams();
    const region = updates.region === undefined ? activeRegion : updates.region;
    const status = updates.status === undefined ? activeStatus : updates.status;
    if (region) sp.set("region", region);
    if (status) sp.set("status", status);
    const qs = sp.toString();
    return `${base}${qs ? `?${qs}` : ""}`;
  }

  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs">
      <Group label="region">
        <Pill href={buildHref({ region: null })} active={!activeRegion}>
          all
        </Pill>
        {regions.map((r) => (
          <Pill key={r} href={buildHref({ region: r })} active={activeRegion === r}>
            {r}
          </Pill>
        ))}
      </Group>
      <Group label="status">
        <Pill href={buildHref({ status: null })} active={!activeStatus}>
          all
        </Pill>
        {STATUSES.map((s) => (
          <Pill key={s} href={buildHref({ status: s })} active={activeStatus === s}>
            {s}
          </Pill>
        ))}
      </Group>
    </div>
  );
}
