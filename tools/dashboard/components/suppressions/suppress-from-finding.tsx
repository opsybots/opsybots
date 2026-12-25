// SPDX-License-Identifier: Apache-2.0
"use client";

import { createContext, useContext, useState, useTransition } from "react";
import { Drawer } from "@/components/ui/drawer";
import { Button } from "@/components/ui/button";
import { SuppressionForm, prefillFrom } from "./suppression-form";
import { addSuppression } from "@/app/(app)/agents/[agent_id]/suppressions/actions";
import type { Finding } from "@/lib/schema/findings";
import type { Suppression } from "@/lib/schema/suppressions";
import { appPath } from "@/lib/front-door";

interface SuppressContextValue {
  open: (finding: Finding, agentId: string) => void;
}

const SuppressContext = createContext<SuppressContextValue | null>(null);

/** Returns the suppress controller, or null when no provider wraps the tree. */
export function useSuppressFromFinding(): SuppressContextValue | null {
  return useContext(SuppressContext);
}

/** What the drawer says once the suppression is saved. The list shows it at once. */
export function SuppressedMessage({ agentId, onDone }: { agentId: string; onDone: () => void }) {
  return (
    <div className="space-y-3 text-sm">
      <p className="font-medium text-fg">Suppressed.</p>
      <a
        href={appPath(`/agents/${agentId}/suppressions`)}
        className="inline-block text-xs font-medium text-accent-text hover:underline"
      >
        Manage in suppressions editor ↗
      </a>
      <div className="flex justify-end">
        <Button variant="accent" size="sm" onClick={onDone}>
          Done
        </Button>
      </div>
    </div>
  );
}

export function SuppressFromFindingProvider({
  accountId,
  defaultAddedBy,
  children,
}: {
  /** The account the page is showing. */
  accountId: string | null;
  defaultAddedBy: string;
  children: React.ReactNode;
}) {
  const [target, setTarget] = useState<{ finding: Finding; agentId: string; accountId: string | null } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [pending, startTransition] = useTransition();

  function open(finding: Finding, agentId: string) {
    setError(null);
    setDone(false);
    // The account is the finding's, taken now: switching account leaves this drawer open.
    setTarget({ finding, agentId, accountId });
  }

  function close() {
    setTarget(null);
    setError(null);
    setDone(false);
  }

  function handleSubmit(entry: Suppression) {
    if (!target) return;
    setError(null);
    const { agentId, accountId: account_id } = target;
    startTransition(async () => {
      const res = await addSuppression({ agent_id: agentId, account_id, entry });
      if (!res.ok) {
        const e = res.error;
        setError(
          e && "code" in e ? `${e.code} on ${e.resource}: ${e.message}` : e?.message ?? "save failed",
        );
        return;
      }
      setDone(true);
    });
  }

  return (
    <SuppressContext.Provider value={{ open }}>
      {children}
      <Drawer open={!!target} title="Suppress finding" onClose={close}>
        {error ? (
          <div className="mb-3 rounded-md border border-status-risk/30 bg-status-risk/10 p-2 text-xs text-status-risk">
            {error}
          </div>
        ) : null}
        {!target ? null : done ? (
          <SuppressedMessage agentId={target.agentId} onDone={close} />
        ) : (
          <SuppressionForm
            initial={null}
            prefill={prefillFrom(target.finding)}
            defaultAddedBy={defaultAddedBy}
            pending={pending}
            onSubmit={handleSubmit}
            onCancel={close}
            submitLabel="Add suppression"
          />
        )}
      </Drawer>
    </SuppressContext.Provider>
  );
}
