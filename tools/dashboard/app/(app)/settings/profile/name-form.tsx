// SPDX-License-Identifier: Apache-2.0
"use client";
import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { updateDisplayName } from "./actions";

export function NameForm({ initial }: { initial: string | null }) {
  const [name, setName] = useState(initial ?? "");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [pending, startTransition] = useTransition();
  const router = useRouter();

  return (
    <form
      className="space-y-2"
      onSubmit={(e) => {
        e.preventDefault();
        setError(null);
        setSaved(false);
        startTransition(async () => {
          const r = await updateDisplayName(name);
          if (r.ok) {
            setSaved(true);
            router.refresh();
          } else {
            setError(r.message);
          }
        });
      }}
    >
      <label htmlFor="display-name" className="block text-sm font-medium text-fg">
        Display name
      </label>
      <p className="text-xs text-fg-muted">Shown in the menu at the top right, and to your teammates.</p>
      <div className="flex gap-2">
        <input
          id="display-name"
          value={name}
          maxLength={80}
          onChange={(e) => setName(e.target.value)}
          className="flex-1 rounded-md border border-line bg-surface px-2.5 py-1.5 text-sm text-fg"
        />
        <button
          type="submit"
          disabled={pending || name.trim() === (initial ?? "")}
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
