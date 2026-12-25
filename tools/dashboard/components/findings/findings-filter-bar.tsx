// SPDX-License-Identifier: Apache-2.0
"use client";

import { Select } from "@/components/ui/select";
import type { AgentOption } from "@/lib/all-findings";
import type { Severity } from "@/lib/schema/findings";

/**
 * One labelled dropdown. `value=""` is the all option, so the control is CONTROLLED rather than
 * defaulted: a filter restored from the URL shows in the toolbar instead of leaving the list
 * filtered while the control reads "All".
 */
function Field({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string | undefined;
  onChange: (v: string | undefined) => void;
  options: { value: string; label: string }[];
}) {
  return (
    <label className="flex items-center gap-1.5">
      <span className="text-fg-faint">{label}</span>
      <Select
        aria-label={label}
        value={value ?? ""}
        onChange={(e) => onChange(e.target.value || undefined)}
        className="w-auto py-1 text-xs"
      >
        <option value="">All</option>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </Select>
    </label>
  );
}

/**
 * One toolbar over the findings list.
 *
 * It was three rows of chips, one per value: the agent set alone was ten chips wrapping to two
 * lines (spec section 3). The props are UNCHANGED from the chip version on purpose, because this
 * is a presentation swap and nothing about what a filter MEANS moves. In particular no predicate
 * is added: FindingFilters has five and lib/findings-histogram.ts has five matching dimensions,
 * and a sixth here without a sixth there would make the summary bar count findings the list is
 * hiding.
 *
 * A dimension with one value is not a choice and stays hidden, the same rule the chip version had.
 * `alwaysShowRegion` overrides that for /agents/[agent_id], where the control is expected.
 */
export function FindingsFilterBar({
  agents,
  regions,
  severities,
  agent,
  region,
  severity,
  showSuppressed,
  onAgent,
  onRegion,
  onSeverity,
  onShowSuppressed,
  alwaysShowRegion = false,
}: {
  agents: AgentOption[];
  regions: string[];
  severities: Severity[];
  agent?: string;
  region?: string;
  severity?: Severity;
  showSuppressed: boolean;
  onAgent: (v: string | undefined) => void;
  onRegion: (v: string | undefined) => void;
  onSeverity: (v: Severity | undefined) => void;
  onShowSuppressed: (v: boolean) => void;
  alwaysShowRegion?: boolean;
}) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-y border-line py-2 text-xs">
      {agents.length > 1 ? (
        <Field
          label="Agent"
          value={agent}
          onChange={onAgent}
          options={agents.map((a) => ({ value: a.id, label: a.name }))}
        />
      ) : null}
      {regions.length > 1 || alwaysShowRegion ? (
        <Field
          label="Region"
          value={region}
          onChange={onRegion}
          options={regions.map((r) => ({ value: r, label: r }))}
        />
      ) : null}
      {severities.length > 1 ? (
        <Field
          label="Severity"
          value={severity}
          onChange={(v) => onSeverity(v as Severity | undefined)}
          options={severities.map((s) => ({ value: s, label: s }))}
        />
      ) : null}
      <label className="ml-auto inline-flex cursor-pointer items-center gap-1.5 text-fg-muted">
        <input
          type="checkbox"
          checked={showSuppressed}
          onChange={(e) => onShowSuppressed(e.target.checked)}
          className="h-3.5 w-3.5 rounded-sm border-line accent-accent"
        />
        show suppressed
      </label>
    </div>
  );
}
