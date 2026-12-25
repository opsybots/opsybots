// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { setRuleCadence } from "../actions";
import { cadenceForExpression, type SchedulePreset } from "@/lib/fleet/schedule";
import { humanizeSchedule, type AgentRuleView } from "@/lib/fleet/health";
import { ruleDiscriminators } from "@/lib/fleet/rule-label";

function ruleLabel(rule: AgentRuleView): string {
  const cadence = humanizeSchedule(rule.scheduleExpression ?? undefined);
  return rule.enabled ? cadence : `${cadence} (off)`;
}

export function ScheduleCell({
  accountId,
  agentId,
  rules,
  canEdit,
  managerAvailable,
}: {
  accountId: string;
  agentId: string;
  rules: AgentRuleView[];
  canEdit: boolean;
  managerAvailable: boolean;
}) {
  const router = useRouter();
  const [editing, setEditing] = useState(false);
  const [isPending, start] = useTransition();
  const [staged, setStaged] = useState<Record<string, SchedulePreset>>({});
  const [msg, setMsg] = useState<string | null>(null);

  if (rules.length === 0) return <span className="text-fg-muted">no schedule</span>;

  const editable = canEdit && managerAvailable;
  // A multi-region agent has one rule per region, all on the same cron, so the cadence alone
  // renders as N identical lines. null for a single rule, which needs nothing to disambiguate.
  const discriminators = ruleDiscriminators(rules);

  if (!editing) {
    return (
      <div className="flex flex-col items-start gap-0.5 text-fg-muted">
        {rules.map((r, i) => (
          <span key={r.name} className={r.enabled ? "" : "opacity-60"}>
            {discriminators[i] ? (
              <span className="text-fg-faint">{discriminators[i]} </span>
            ) : null}
            {ruleLabel(r)}
          </span>
        ))}
        {editable ? (
          <button
            onClick={() => setEditing(true)}
            className="text-xs font-medium text-accent-text underline"
          >
            Edit
          </button>
        ) : null}
      </div>
    );
  }

  return (
    <div className="flex flex-col items-start gap-1.5">
      {rules.map((rule, i) => {
        const live = cadenceForExpression(rule.scheduleExpression);
        const choice = staged[rule.name] ?? (live === "custom" ? "custom" : live);
        const dirty = choice !== live && choice !== "custom";
        return (
          <div key={rule.name} className="flex items-center gap-2">
            {discriminators[i] ? (
              <span className="w-20 shrink-0 text-xs text-fg-faint">{discriminators[i]}</span>
            ) : null}
            <select
              aria-label={`${rule.name} cadence`}
              value={choice}
              disabled={isPending}
              onChange={(e) => setStaged((s) => ({ ...s, [rule.name]: e.target.value as SchedulePreset }))}
              className="rounded-md border border-line bg-surface px-1.5 py-1 text-xs text-fg focus:border-accent focus:outline-hidden focus:ring-1 focus:ring-accent"
            >
              <option value="daily">daily</option>
              <option value="weekly">weekly</option>
              <option value="monthly">monthly</option>
              <option value="custom" disabled>
                {live === "custom" ? `custom (${rule.scheduleExpression ?? "-"})` : "custom"}
              </option>
            </select>
            {dirty ? (
              <Button
                variant="outline"
                size="sm"
                disabled={isPending}
                onClick={() =>
                  start(async () => {
                    setMsg(null);
                    const r = await setRuleCadence(accountId, agentId, rule.name, choice as SchedulePreset);
                    if (!r.ok) setMsg(r.message);
                    else {
                      setStaged((s) => {
                        const next = { ...s };
                        delete next[rule.name];
                        return next;
                      });
                      router.refresh();
                    }
                  })
                }
              >
                Apply
              </Button>
            ) : null}
          </div>
        );
      })}
      <button
        onClick={() => setEditing(false)}
        className="text-xs text-fg-muted underline hover:text-fg"
      >
        Done
      </button>
      {msg ? <span className="text-xs text-status-risk">{msg}</span> : null}
    </div>
  );
}
