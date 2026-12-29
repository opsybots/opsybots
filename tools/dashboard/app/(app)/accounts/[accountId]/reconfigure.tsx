// SPDX-License-Identifier: Apache-2.0
"use client";

import { useMemo, useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { DisclosureRow } from "@/components/manage/disclosure-row";
import { ApplyInAws } from "@/components/manage/apply-in-aws";
import { ONBOARDING_AGENTS } from "@/lib/onboarding/agents";
import { diffReconfigure, type DeployedConfig } from "@/lib/fleet/reconfigure";
import { startReconfigure, recheckReconfigure } from "../actions";

const inputClass =
  "mt-1 w-full max-w-xl rounded-lg border border-line bg-surface px-2.5 py-1.5 text-sm text-fg focus:border-accent focus:outline-hidden focus:ring-1 focus:ring-accent";

export function ReconfigurePanel({
  accountId,
  current,
}: {
  accountId: string;
  current: DeployedConfig;
}) {
  const router = useRouter();
  const [pending, start] = useTransition();
  const [agentIds, setAgentIds] = useState<string[]>(current.agentIds);
  const [regions, setRegions] = useState(current.regions ?? "");
  const [orgContext, setOrgContext] = useState(current.orgContext ?? "");
  const [links, setLinks] = useState<{
    consoleUrl: string;
    cli: string;
    changes: { param: string; value: string }[];
  } | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const diff = useMemo(
    () => diffReconfigure(current, { agentIds, regions, orgContext }),
    [current, agentIds, regions, orgContext],
  );
  const canReview = diff.ok && !diff.noop;

  const toggle = (id: string) =>
    setAgentIds((ids) => (ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id]));

  const invalidateReview = () => {
    if (links) {
      setLinks(null);
      setMsg(null);
    }
  };

  return (
    <DisclosureRow title="Settings" sublabel="agents, scan regions, about your organization">
      <div className="space-y-3">
        <p className="text-xs text-fg-muted">
          Changes here apply through a stack update you run in the connected account. An agent you add
          scans once straight away. One you remove keeps its past findings.
        </p>

        <fieldset className="space-y-1.5">
          <legend className="text-xs font-medium text-fg">Deployed agents</legend>
          <div className="grid gap-x-4 sm:grid-cols-2">
            {ONBOARDING_AGENTS.map((a) => (
              <label key={a.id} className="flex items-center gap-2 py-1 text-sm text-fg">
                <input
                  type="checkbox"
                  className="h-4 w-4 accent-accent"
                  checked={agentIds.includes(a.id)}
                  onChange={() => {
                    toggle(a.id);
                    invalidateReview();
                  }}
                />
                {a.label}
              </label>
            ))}
          </div>
        </fieldset>
        {!diff.ok && agentIds.length === 0 ? (
          <p className="text-xs text-status-risk">{diff.error}</p>
        ) : null}

        <label className="block text-sm">
          <span className="block text-xs font-medium text-fg">Scan regions</span>
          <input
            value={regions}
            onChange={(e) => {
              setRegions(e.target.value);
              invalidateReview();
            }}
            placeholder="us-east-1, us-west-2"
            className={inputClass}
          />
          {!diff.ok && agentIds.length > 0 ? (
            <span className="mt-1 block text-xs text-status-risk">{diff.error}</span>
          ) : null}
        </label>

        <div className="space-y-1.5 pt-1">
          <label htmlFor="org-context" className="block text-xs font-medium text-fg">
            About your organization
          </label>
          <p id="org-context-help" className="text-xs text-fg-muted">
            A few words the agents weigh when they grade findings, such as a healthcare company that
            must meet HIPAA.
          </p>
          <textarea
            id="org-context"
            aria-describedby="org-context-help"
            value={orgContext}
            onChange={(e) => {
              setOrgContext(e.target.value);
              invalidateReview();
            }}
            rows={3}
            className={`${inputClass} mt-0 align-top`}
          />
        </div>

        {diff.ok && diff.noop ? <p className="text-xs text-fg-muted">No changes.</p> : null}
        {diff.ok && !diff.noop ? (
          <ul className="list-disc pl-5 text-xs text-fg">
            {diff.humanDiff.map((line, i) => (
              <li key={i}>{line}</li>
            ))}
          </ul>
        ) : null}

        {!links ? (
          <Button
            variant="outline"
            size="sm"
            disabled={pending || !canReview}
            onClick={() =>
              start(async () => {
                setMsg(null);
                const r = await startReconfigure(accountId, { agentIds, regions, orgContext });
                if (!r.ok) return setMsg(r.message);
                setLinks({ consoleUrl: r.consoleUrl, cli: r.cli, changes: r.changes });
              })
            }
          >
            Review change
          </Button>
        ) : null}

        {links ? (
          <div className="space-y-2 text-xs text-fg-muted">
            <ApplyInAws
              mode="update"
              openStackUrl={links.consoleUrl}
              changes={links.changes}
              cli={links.cli}
            />
            <p>When the update finishes, click Recheck.</p>
          </div>
        ) : null}

        {links ? (
          <Button
            variant="outline"
            size="sm"
            disabled={pending}
            onClick={() =>
              start(async () => {
                setMsg(null);
                const r = await recheckReconfigure(accountId);
                if (!r.ok) return setMsg(r.message);
                setMsg(
                  `Up to date. Agents deployed: ${r.agentIds.length}.${
                    r.reconciled ? ` Schedules restored: ${r.reconciled}.` : ""
                  }`,
                );
                setLinks(null);
                router.refresh();
              })
            }
          >
            Recheck
          </Button>
        ) : null}

        {msg ? <p role="status" className="text-xs text-fg-muted">{msg}</p> : null}
      </div>
    </DisclosureRow>
  );
}
