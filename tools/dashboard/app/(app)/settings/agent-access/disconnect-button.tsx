// SPDX-License-Identifier: Apache-2.0
"use client";

import { useEffect, useRef, useState, useTransition } from "react";
import { Button } from "@/components/ui/button";
import { disconnectAgents } from "./actions";
import { attemptDisconnect } from "./disconnect";

export const DISCONNECT_WARNING =
  "This signs you out of the dashboard and ends every agent's sign-in. An agent can keep reading for up to an hour.";

/**
 * Ends this person's sign-ins, agents' included. It asks first, because it also signs them out here.
 * Focus goes to the warning when it opens, so a screen reader reads it and the next Tab reaches Yes,
 * and back to the opening button on Cancel or a failure.
 */
export function DisconnectButton() {
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();
  const warning = useRef<HTMLParagraphElement>(null);
  const opener = useRef<HTMLButtonElement>(null);

  // Which element takes focus once the next render has put it on the page.
  const focusNext = useRef<"warning" | "opener" | null>(null);
  useEffect(() => {
    const target = focusNext.current === "warning" ? warning.current : opener.current;
    if (focusNext.current) target?.focus();
    focusNext.current = null;
  }, [confirming]);

  function open() {
    setError(null);
    focusNext.current = "warning";
    setConfirming(true);
  }
  function close() {
    focusNext.current = "opener";
    setConfirming(false);
  }

  return (
    <div className="space-y-2">
      {confirming ? (
        <div className="space-y-2">
          <p
            id="disconnect-warning"
            ref={warning}
            tabIndex={-1}
            className="max-w-prose text-xs text-status-risk outline-none"
          >
            {DISCONNECT_WARNING}
          </p>
          <div className="flex items-center gap-2">
            <Button
              variant="danger"
              size="md"
              disabled={pending}
              aria-describedby="disconnect-warning"
              onClick={() => {
                setError(null);
                startTransition(async () => {
                  const message = await attemptDisconnect(disconnectAgents);
                  if (message) {
                    setError(message);
                    close();
                  }
                });
              }}
            >
              {pending ? "Disconnecting" : "Yes, disconnect my agents"}
            </Button>
            <Button variant="ghost" size="md" disabled={pending} onClick={close}>
              Cancel
            </Button>
          </div>
        </div>
      ) : (
        <Button ref={opener} variant="outline" size="md" onClick={open}>
          Disconnect my agents
        </Button>
      )}
      {error ? (
        <p role="alert" className="text-xs text-status-risk">
          {error}
        </p>
      ) : null}
    </div>
  );
}
