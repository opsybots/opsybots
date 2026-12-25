// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { renameConnection } from "../actions";

export function RenameForm({ accountId, initial }: { accountId: string; initial: string }) {
  const [name, setName] = useState(initial);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [pending, startTransition] = useTransition();
  const router = useRouter();

  return (
    <form
      className="space-y-2 rounded-lg border border-line bg-surface p-4"
      onSubmit={(e) => {
        e.preventDefault();
        setError(null);
        setSaved(false);
        startTransition(async () => {
          const r = await renameConnection(accountId, name);
          if (r.ok) {
            setSaved(true);
            router.refresh();
          } else {
            setError(r.message);
          }
        });
      }}
    >
      <label htmlFor="conn-name" className="block text-sm font-medium text-fg">
        Connection name
      </label>
      <p className="text-xs text-fg-muted">
        What this account is called in the sidebar and on the Connections page. Changing it does
        not touch anything in AWS.
      </p>
      <div className="flex gap-2">
        <input
          id="conn-name"
          value={name}
          maxLength={100}
          onChange={(e) => setName(e.target.value)}
          className="flex-1 rounded-md border border-line bg-surface px-2.5 py-1.5 text-sm text-fg"
        />
        <button
          type="submit"
          disabled={pending || name.trim() === initial}
          className="rounded-md border border-line px-3 py-1.5 text-sm font-medium text-fg disabled:opacity-50"
        >
          {pending ? "Saving" : "Save"}
        </button>
      </div>
      {error ? <p className="text-xs text-status-risk">{error}</p> : null}
      {saved ? <p className="text-xs text-fg-muted">Saved.</p> : null}
    </form>
  );
}
