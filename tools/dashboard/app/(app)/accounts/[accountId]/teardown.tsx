// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState, useTransition } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { DisclosureRow } from "@/components/manage/disclosure-row";
import { ApplyInAws } from "@/components/manage/apply-in-aws";
import { joinNames } from "@/lib/join-names";
import { startTeardown, confirmTeardown, cancelTeardown } from "../actions";

export function TeardownPanel({
  accountId,
  tearingDown,
  initialLinks,
  slackChannelsLeft,
  slackChannelsTicked,
}: {
  accountId: string;
  tearingDown: boolean;
  initialLinks?: { consoleUrl: string; cli: string } | null;
  /** Slack channels whose only ticked account is this one. */
  slackChannelsLeft: string[];
  /** Slack channels that tick this account, alone or with others. */
  slackChannelsTicked: string[];
}) {
  const router = useRouter();
  const [isPending, start] = useTransition();
  const [confirmText, setConfirmText] = useState("");
  const [links, setLinks] = useState<{ consoleUrl: string; cli: string } | null>(initialLinks ?? null);
  const [msg, setMsg] = useState<string | null>(null);

  const armed = confirmText.trim() === accountId;
  const one = slackChannelsLeft.length === 1;

  const footnote = (
    <>
      If these agents were deployed before v0.4.0, the findings bucket may remain after delete. Empty and
      delete <code>{`<prefix>`}-agent-findings</code> and schedule its KMS key for deletion to fully clean
      up.
    </>
  );

  return (
    <DisclosureRow
      tone="danger"
      title="Tear down agents"
      sublabel="deletes findings too"
      defaultOpen={tearingDown}
    >
      <div className="space-y-3 text-sm text-fg-muted">
        <p>
          This removes the OpsyBots agent stack from account <code>{accountId}</code> in your own AWS
          account. The default delete also{" "}
          <strong className="text-red-700 dark:text-red-300">wipes stored findings</strong> (bucket and
          key). You run the delete with your own credentials; the dashboard never gains delete access.
        </p>

        {slackChannelsLeft.length > 0 || slackChannelsTicked.length > 0 ? (
          <p className="break-words">
            {slackChannelsLeft.length > 0 ? (
              <>
                The Slack {one ? "channel" : "channels"} {joinNames(slackChannelsLeft)} will have no
                accounts left. Remove {one ? "it" : "them"} under{" "}
                <Link href="/settings/notifications" className="underline hover:text-fg">
                  Settings, Notifications
                </Link>{" "}
                if you no longer need {one ? "it" : "them"}.{" "}
              </>
            ) : null}
            {/* An admin repairing a broken connection removes the account first, and its ticks go too. */}
            {slackChannelsTicked.length > 0 ? (
              <>
                If you connect this account again, its weekly brief won&apos;t post to the Slack{" "}
                {slackChannelsTicked.length === 1 ? "channel" : "channels"}{" "}
                {joinNames(slackChannelsTicked)} until you add it back.
              </>
            ) : null}
          </p>
        ) : null}

        {!tearingDown && !links ? (
          <div className="space-y-2.5">
            <label htmlFor="teardown-confirm" className="block text-xs text-fg-muted">
              Type the account id <code>{accountId}</code> to confirm:
            </label>
            <input
              id="teardown-confirm"
              autoComplete="off"
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
              className="block w-full max-w-xs rounded-lg border border-line bg-surface px-2.5 py-1.5 text-sm text-fg focus:border-accent focus:outline-hidden focus:ring-1 focus:ring-accent"
            />
            <Button
              variant="danger"
              disabled={!armed || isPending}
              onClick={() =>
                start(async () => {
                  const r = await startTeardown(accountId);
                  if (r.ok) {
                    setLinks({ consoleUrl: r.consoleUrl, cli: r.cli });
                    router.refresh();
                  } else {
                    setMsg(r.message);
                  }
                })
              }
            >
              Start teardown
            </Button>
          </div>
        ) : null}

        {tearingDown || links ? (
          <div className="space-y-3">
            {links ? (
              <ApplyInAws
                mode="delete"
                openStackUrl={links.consoleUrl}
                cli={links.cli}
                footnote={footnote}
              />
            ) : (
              <p className="text-xs">Reload the page to restore the console link and CLI command.</p>
            )}
            <div className="flex items-center gap-3">
              <Button
                variant="outline"
                size="sm"
                disabled={isPending}
                onClick={() =>
                  start(async () => {
                    const r = await confirmTeardown(accountId);
                    if (r.state === "torn_down") {
                      router.push("/accounts");
                    } else {
                      setMsg(r.message ?? "Still present");
                    }
                  })
                }
              >
                Recheck
              </Button>
              <button
                disabled={isPending}
                onClick={() =>
                  start(async () => {
                    setMsg(null);
                    const r = await cancelTeardown(accountId);
                    if (!r.ok) return setMsg(r.message ?? "Couldn't cancel. Try again.");
                    setLinks(null);
                    router.refresh();
                  })
                }
                className="py-1 text-xs text-fg-muted underline hover:text-fg disabled:opacity-50"
              >
                Cancel teardown
              </button>
            </div>
          </div>
        ) : null}

        {msg ? <p role="status" className="text-xs text-status-risk">{msg}</p> : null}
      </div>
    </DisclosureRow>
  );
}
