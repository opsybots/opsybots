// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { checkConnection, removePending } from "./actions";

export function AccountActions({
  accountId,
  pending = false,
}: {
  accountId: string;
  pending?: boolean;
}) {
  const router = useRouter();
  const [isPending, start] = useTransition();
  const [msg, setMsg] = useState<string | null>(null);

  return (
    <span className="flex items-center gap-3">
      {msg ? <span className="text-xs text-fg-muted">{msg}</span> : null}
      {pending ? (
        <button
          disabled={isPending}
          onClick={() =>
            start(async () => {
              const r = await checkConnection(accountId);
              if (r.state === "active") {
                setMsg("Connected");
                router.refresh();
              } else if (r.state === "scanning") {
                setMsg("Scan running…");
              } else if (r.state === "error") {
                setMsg(r.message ?? "Error");
              } else {
                setMsg("Waiting…");
              }
            })
          }
          className="text-xs underline disabled:opacity-50"
        >
          Check now
        </button>
      ) : null}
      <button
        disabled={isPending}
        onClick={() =>
          start(async () => {
            const r = await removePending(accountId);
            if (r.ok) {
              router.refresh();
            } else {
              setMsg(r.message ?? "Couldn't remove");
            }
          })
        }
        className="text-xs text-red-600 underline disabled:opacity-50"
      >
        Remove
      </button>
    </span>
  );
}
