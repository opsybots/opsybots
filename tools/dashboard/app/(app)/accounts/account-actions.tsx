// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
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
  const [confirming, setConfirming] = useState(false);

  if (confirming) {
    return (
      <span className="flex flex-wrap items-center gap-x-3 gap-y-2 text-xs">
        <span className="text-fg-muted">Remove this connection? Nothing in AWS is deleted.</span>
        <Button
          variant="danger"
          size="sm"
          disabled={isPending}
          onClick={() =>
            start(async () => {
              const r = await removePending(accountId);
              if (r.ok) {
                router.refresh();
              } else {
                setMsg(r.message ?? "Couldn't remove");
                setConfirming(false);
              }
            })
          }
        >
          Remove
        </Button>
        <Button variant="outline" size="sm" disabled={isPending} onClick={() => setConfirming(false)}>
          Keep it
        </Button>
      </span>
    );
  }

  return (
    <span className="flex flex-wrap items-center gap-x-3 gap-y-2">
      {msg ? <span role="status" className="text-xs text-fg-muted">{msg}</span> : null}
      {pending ? (
        <Button
          variant="outline"
          size="sm"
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
        >
          Check now
        </Button>
      ) : null}
      <Button
        variant="outline"
        size="sm"
        className="text-red-700 dark:text-red-300"
        disabled={isPending}
        onClick={() => setConfirming(true)}
      >
        Remove
      </Button>
    </span>
  );
}
