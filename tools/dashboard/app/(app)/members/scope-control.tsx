// SPDX-License-Identifier: Apache-2.0
"use client";

import { useMemo, useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { setMemberScope } from "./scope-actions";

export interface ScopeAccountOption {
  accountId: string;
  label: string;
}

const fieldClass =
  "rounded-lg border border-line bg-surface px-2.5 py-1.5 text-sm text-fg focus:border-accent focus:outline-hidden focus:ring-1 focus:ring-accent";

// Above this many options a bare checkbox list is hard to use (a tenant with thousands of connected
// accounts would render as many rows with no way to find one), so a short list has no filter input.
const FILTER_THRESHOLD = 8;

/**
 * The radio + checkbox-list presentation, with no opinion about WHEN a change is persisted
 * (split out of ScopeControl). `ScopeControl` below wires it to commit-on-every-
 * change against an existing membership; the Add member form (customer-members-client.tsx) wires
 * the same picker to plain local state and sends the chosen ids along with the rest of the form on
 * submit, since there is no membership to write to yet. Both callers own the "hide it for an
 * admin" decision (D2), because in the Add form the relevant role is a sibling field's local
 * state, not a prop of this component.
 */
export function ScopeAccountPicker({
  idPrefix,
  scoped,
  selected,
  accountOptions,
  disabled,
  onScopedChange,
  onSelectedChange,
}: {
  idPrefix: string;
  scoped: boolean;
  selected: ReadonlySet<string>;
  accountOptions: ScopeAccountOption[];
  disabled: boolean;
  onScopedChange: (scoped: boolean) => void;
  onSelectedChange: (next: ReadonlySet<string>) => void;
}) {
  const [filter, setFilter] = useState("");

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return accountOptions;
    return accountOptions.filter(
      (a) => a.label.toLowerCase().includes(q) || a.accountId.includes(q),
    );
  }, [accountOptions, filter]);

  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center gap-3 text-xs text-fg">
        <label className="flex items-center gap-1.5">
          <input
            type="radio"
            name={`scope-${idPrefix}`}
            checked={!scoped}
            disabled={disabled}
            onChange={() => onScopedChange(false)}
          />
          All accounts
        </label>
        <label className="flex items-center gap-1.5">
          <input
            type="radio"
            name={`scope-${idPrefix}`}
            checked={scoped}
            disabled={disabled}
            onChange={() => onScopedChange(true)}
          />
          Specific accounts
        </label>
      </div>
      {scoped ? (
        <div className="flex w-56 flex-col gap-1.5 rounded-md border border-line bg-surface-2 p-2">
          {accountOptions.length > FILTER_THRESHOLD ? (
            <input
              type="text"
              placeholder="Filter accounts…"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              className={`${fieldClass} py-1 text-xs`}
            />
          ) : null}
          <ul className="max-h-40 space-y-0.5 overflow-y-auto">
            {filtered.length === 0 ? (
              <li className="px-1 py-0.5 text-xs text-fg-muted">No accounts match.</li>
            ) : (
              filtered.map((a) => (
                <li key={a.accountId}>
                  <label className="flex items-center gap-1.5 px-1 py-0.5 text-xs text-fg">
                    <input
                      type="checkbox"
                      checked={selected.has(a.accountId)}
                      disabled={disabled}
                      onChange={(e) => {
                        const next = new Set(selected);
                        if (e.target.checked) next.add(a.accountId);
                        else next.delete(a.accountId);
                        onSelectedChange(next);
                      }}
                    />
                    <span className="truncate">{a.label}</span>
                  </label>
                </li>
              ))
            )}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

/**
 * Per-row scope control for /members. Rendered ONLY for viewer/editor rows by
 * customer-members-client.tsx (never for admin rows: D2 makes an admin+scoped state impossible,
 * and setMemberScope refuses it server-side regardless of whether this component is ever mounted
 * for one).
 *
 * `accountOptions` is the tenant's FULL account list, fetched by page.tsx with `{ kind: "all" }`
 * (never the viewing admin's own scope): an admin choosing what to grant someone else must be
 * able to see every connected account, not just the ones the admin's own session is scoped to.
 *
 * Every toggle commits immediately (matching the role <select>'s onChange-fires-the-action
 * pattern in customer-members-client.tsx) rather than batching behind a Save button. Each commit sends the
 * FULL desired account-id set, so it is safe to fire repeatedly; `isPending` disables every input
 * for the duration of a commit, which is what keeps two commits from a single control racing.
 */
export function ScopeControl({
  membershipId,
  initialScoped,
  initialAccountIds,
  accountOptions,
}: {
  membershipId: string;
  initialScoped: boolean;
  initialAccountIds: string[];
  accountOptions: ScopeAccountOption[];
}) {
  const router = useRouter();
  const [isPending, start] = useTransition();
  const [scoped, setScoped] = useState(initialScoped);
  const [selected, setSelected] = useState<ReadonlySet<string>>(() => new Set(initialAccountIds));
  const [msg, setMsg] = useState<string | null>(null);

  /**
   * Applies an optimistic {scoped, selected} pair, then persists it. On failure the prior values
   * are restored: a control that "took" the click but silently kept the old server state would
   * misrepresent what is actually granted.
   */
  function commit(nextScoped: boolean, nextSelected: ReadonlySet<string>) {
    const prevScoped = scoped;
    const prevSelected = selected;
    setScoped(nextScoped);
    setSelected(nextSelected);
    start(async () => {
      setMsg(null);
      try {
        await setMemberScope(membershipId, nextScoped, [...nextSelected]);
        router.refresh();
      } catch (e) {
        setScoped(prevScoped);
        setSelected(prevSelected);
        setMsg(e instanceof Error ? e.message : "Something went wrong.");
      }
    });
  }

  return (
    <div className="flex flex-col gap-1.5">
      <ScopeAccountPicker
        idPrefix={membershipId}
        scoped={scoped}
        selected={selected}
        accountOptions={accountOptions}
        disabled={isPending}
        onScopedChange={(next) => commit(next, next ? selected : new Set())}
        onSelectedChange={(next) => commit(true, next)}
      />
      {msg ? <p className="text-xs text-status-risk">{msg}</p> : null}
    </div>
  );
}
