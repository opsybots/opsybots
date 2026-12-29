// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { DisclosureRow } from "@/components/manage/disclosure-row";
import { renameConnection } from "../actions";

export function RenameForm({ accountId, initial }: { accountId: string; initial: string }) {
  const [name, setName] = useState(initial);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [pending, startTransition] = useTransition();
  const router = useRouter();

  return (
    <DisclosureRow title="Name" sublabel="what this account is called here">
      <form
        className="space-y-2"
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
        <label htmlFor="conn-name" className="block text-xs font-medium text-fg">
          Account name
        </label>
        <p className="text-xs text-fg-muted">
          Shown at the top of each page and on AWS Connections. Changing it touches nothing in AWS.
        </p>
        <div className="flex gap-2">
          <input
            id="conn-name"
            value={name}
            maxLength={100}
            onChange={(e) => setName(e.target.value)}
            className="w-full max-w-xs rounded-md border border-line bg-surface px-2.5 py-1.5 text-sm text-fg"
          />
          <Button type="submit" variant="outline" disabled={pending || name.trim() === initial}>
            {pending ? "Saving…" : "Save"}
          </Button>
        </div>
        {error ? <p role="status" className="text-xs text-status-risk">{error}</p> : null}
        {saved ? <p role="status" className="text-xs text-fg-muted">Saved.</p> : null}
      </form>
    </DisclosureRow>
  );
}
