// SPDX-License-Identifier: Apache-2.0
"use client";
import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { checkNowAction } from "@/app/(app)/settings/updates/actions";
import { CHECK_NOW, CHECKING } from "@/lib/updates/copy";

/**
 * Check now on Settings, Updates (customer-edition check-in and updates spec 4.3 and 4.7): runs the
 * update check and the account refresh once, at most once a minute (the action refuses a second click
 * inside the minute in its own words), then re-reads the page so the status line, "Last checked" and the
 * steps show what the check found.
 */
export function CheckNowButton() {
  const [message, setMessage] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();
  const router = useRouter();

  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <button
        type="button"
        disabled={pending}
        className="rounded-md border border-line px-2.5 py-1 text-xs font-medium text-fg transition-colors hover:bg-surface-2 disabled:opacity-50"
        onClick={() => {
          setMessage(null);
          startTransition(async () => {
            const r = await checkNowAction();
            if (!r.ok) {
              setMessage(r.message);
              return;
            }
            router.refresh();
          });
        }}
      >
        {pending ? CHECKING : CHECK_NOW}
      </button>
      {message ? <span className="text-xs text-fg-muted">{message}</span> : null}
    </span>
  );
}
