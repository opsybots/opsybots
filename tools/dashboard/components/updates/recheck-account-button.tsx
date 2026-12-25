// SPDX-License-Identifier: Apache-2.0
"use client";
import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { recheckAccountAction } from "@/app/(app)/settings/updates/actions";
import { ACCOUNT_NOT_UPDATED_YET, CHECK_AGAIN, CHECKING } from "@/lib/updates/copy";

/**
 * Check again on one account's step (customer-edition check-in and updates spec 4.7, "Progress and
 * failures"): re-reads that account's agent versions and stores them, then re-reads the page, so a
 * finished update ticks the step off without waiting for the daily job. Only an account still to do
 * gets a sentence of its own ("isn't on the new version yet"); for any other state the re-read step
 * says it ("Couldn't check this account yet", "After step 1", or the tick).
 */
export function RecheckAccountButton({ accountId }: { accountId: string }) {
  const [message, setMessage] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();
  const router = useRouter();

  return (
    <div className="flex flex-wrap items-center gap-2">
      <button
        type="button"
        disabled={pending}
        className="rounded-md border border-line px-2.5 py-1 text-xs font-medium text-fg transition-colors hover:bg-surface-2 disabled:opacity-50"
        onClick={() => {
          setMessage(null);
          startTransition(async () => {
            const r = await recheckAccountAction(accountId);
            if (!r.ok) {
              setMessage(r.message);
              return;
            }
            if (r.state === "todo") setMessage(ACCOUNT_NOT_UPDATED_YET);
            router.refresh();
          });
        }}
      >
        {pending ? CHECKING : CHECK_AGAIN}
      </button>
      {message ? <span className="text-xs text-fg-muted">{message}</span> : null}
    </div>
  );
}
