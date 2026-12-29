// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { DisclosureRow } from "@/components/manage/disclosure-row";
import { ApplyInAws } from "@/components/manage/apply-in-aws";
import { startDisconnect, confirmDisconnect, cancelDisconnect } from "../actions";

type Links = { consoleUrl: string; cli: string; changes: { param: string; value: string }[] };

export function DisconnectPanel({
  accountId,
  disconnecting,
}: {
  accountId: string;
  disconnecting: boolean;
}) {
  const router = useRouter();
  const [pending, start] = useTransition();
  const [links, setLinks] = useState<Links | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  return (
    <DisclosureRow tone="danger" title="Disconnect" sublabel="keep findings" defaultOpen={disconnecting}>
      <div className="space-y-3 text-xs text-fg-muted">
        <p>
          Stops scanning this account but keeps its findings bucket. Removes all agents via a stack
          update; your data stays. (To delete the data too, use Tear down.)
        </p>

        {!disconnecting && !links ? (
          <Button
            variant="danger"
            size="sm"
            disabled={pending}
            onClick={() =>
              start(async () => {
                setMsg(null);
                const r = await startDisconnect(accountId);
                if (!r.ok) return setMsg(r.message);
                setLinks({ consoleUrl: r.consoleUrl, cli: r.cli, changes: r.changes });
                router.refresh();
              })
            }
          >
            Disconnect, keep findings
          </Button>
        ) : null}

        {links ? (
          <ApplyInAws
            mode="update"
            openStackUrl={links.consoleUrl}
            changes={links.changes}
            cli={links.cli}
          />
        ) : null}

        {disconnecting || links ? (
          <div className="flex gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={pending}
              onClick={() =>
                start(async () => {
                  setMsg(null);
                  const r = await confirmDisconnect(accountId);
                  if (r.state === "disconnected") {
                    setLinks(null);
                    setMsg("Disconnected. Findings kept.");
                    router.refresh();
                  } else {
                    setMsg(r.message);
                  }
                })
              }
            >
              Recheck
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={pending}
              onClick={() =>
                start(async () => {
                  setMsg(null);
                  const r = await cancelDisconnect(accountId);
                  if (!r.ok) return setMsg(r.message ?? "Couldn't cancel. Try again.");
                  setLinks(null);
                  router.refresh();
                })
              }
            >
              Cancel
            </Button>
          </div>
        ) : null}

        {msg ? <p role="status">{msg}</p> : null}
      </div>
    </DisclosureRow>
  );
}
