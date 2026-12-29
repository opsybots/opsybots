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
  return `Runs ${cadence}${rule.enabled ? "" : " (off)"}`;
}

export function ScheduleCell({
  accountId,
  agentId,
  agentName,
  rules,
  canEdit,
  managerAvailable,
}: {
  accountId: string;
  agentId: string;
  agentName: string;
  rules: AgentRuleView[];
  canEdit: boolean;
  managerAvailable: boolean;
}) {
  const router = useRouter();
  const [editing, setEditing] = useState(false);
  const [isPending, start] = useTransition();
  const [staged, setStaged] = useState<Record<string, SchedulePreset>>({});
  const [msg, setMsg] = useState<string | null>(null);

  if (rules.length === 0) return <span className="text-fg-muted">No schedule</span>;

  const editable = canEdit && managerAvailable;
  // A multi-region agent has one rule per region, all on the same cron, so the cadence alone
  // renders as N identical lines. null for a single rule, which needs nothing to disambiguate.
  const discriminators = ruleDiscriminators(rules);

  if (!editing) {
    return (
      <div className="flex flex-wrap items-baseline gap-x-2 text-fg-muted">
        <div className="flex flex-col gap-0.5">
          {rules.map((r, i) => (
            <span key={r.name} className={r.enabled ? "" : "opacity-60"}>
              {discriminators[i] ? (
                <span className="text-fg-faint">{discriminators[i]} </span>
              ) : null}
              {ruleLabel(r)}
            </span>
          ))}
        </div>
        {editable ? (
          <button
            onClick={() => setEditing(true)}
            className="py-1 text-xs font-medium text-accent-text underline"
          >
            Edit<span className="sr-only"> when {agentName} runs</span>
          </button>
        ) : null}
      </div>
    );
  }

  const changed = rules.flatMap((rule) => {
    const choice = staged[rule.name];
    return choice && choice !== cadenceForExpression(rule.scheduleExpression)
      ? [{ rule: rule.name, choice }]
      : [];
  });

  function close() {
    setStaged({});
    setMsg(null);
    setEditing(false);
  }

  /** Every change, or a message saying which one stopped it. What was saved before that stays saved,
   *  and the refresh shows it. */
  function save() {
    start(async () => {
      setMsg(null);
      for (const { rule, choice } of changed) {
        const r = await setRuleCadence(accountId, agentId, rule, choice);
        if (!r.ok) {
          setMsg(r.message);
          router.refresh();
          return;
        }
      }
      close();
      router.refresh();
    });
  }

  return (
    <div className="flex flex-col items-start gap-1.5">
      {rules.map((rule, i) => {
        const live = cadenceForExpression(rule.scheduleExpression);
        return (
          <div key={rule.name} className="flex items-center gap-2">
            {discriminators[i] ? (
              <span className="w-20 shrink-0 text-xs text-fg-faint">{discriminators[i]}</span>
            ) : null}
            <select
              aria-label={`How often ${agentName} runs${discriminators[i] ? `, ${discriminators[i]}` : ""}`}
              value={staged[rule.name] ?? live}
              disabled={isPending}
              onChange={(e) => setStaged((s) => ({ ...s, [rule.name]: e.target.value as SchedulePreset }))}
              className="rounded-md border border-line bg-surface px-1.5 py-1 text-xs text-fg focus:border-accent focus:outline-hidden focus:ring-1 focus:ring-accent"
            >
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
              <option value="monthly">Monthly</option>
              <option value="custom" disabled>
                {live === "custom" ? `Custom (${rule.scheduleExpression ?? "-"})` : "Custom"}
              </option>
            </select>
          </div>
        );
      })}
      <div className="flex gap-2">
        <Button variant="accent" size="sm" disabled={isPending || changed.length === 0} onClick={save}>
          {isPending ? "Saving…" : "Save"}
        </Button>
        <Button variant="outline" size="sm" disabled={isPending} onClick={close}>
          Cancel
        </Button>
      </div>
      {msg ? (
        <span role="status" className="text-xs text-status-risk">
          {msg}
        </span>
      ) : null}
    </div>
  );
}
