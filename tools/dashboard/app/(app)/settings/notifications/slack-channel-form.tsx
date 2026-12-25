// SPDX-License-Identifier: Apache-2.0
"use client";

import { useId, useState } from "react";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import type { SlackAccountOption, SlackChannelRow } from "@/lib/slack/channels-view";
import type { SlackCoverage } from "@/lib/tenancy/slack-channels-repo";
import { saveSlackChannel, type SaveSlackChannelInput } from "./actions";
import {
  Announcement,
  reachedServer,
  FIELD_CLASS,
  SlackUrlField,
  useSlackAction,
  useSlackAnnounce,
} from "./slack-shared";

/** The account filter appears above this many, where it starts to help. */
const FILTER_ABOVE = 8;

export function filterAccounts(accounts: SlackAccountOption[], query: string): SlackAccountOption[] {
  const q = query.trim().toLowerCase();
  if (!q) return accounts;
  // An ID is often written 1111-2222-3333.
  const digits = q.replace(/[\s-]/g, "");
  const isId = /^\d+$/.test(digits);
  return accounts.filter(
    (a) => a.name.toLowerCase().includes(q) || (isId && a.accountId.includes(digits)),
  );
}

/**
 * The accounts the form offers: those the channel had when it opened, then the other connected ones.
 * One that isn't connected is offered only if the channel had it.
 */
export function listedAccounts(
  accounts: SlackAccountOption[],
  had: readonly string[],
): SlackAccountOption[] {
  return [
    ...accounts.filter((a) => had.includes(a.accountId)),
    ...accounts.filter((a) => a.active && !had.includes(a.accountId)),
  ];
}

/** Filtered only while the search box is shown, so nothing is filtered out of sight. */
export function shownAccounts(listed: SlackAccountOption[], query: string): SlackAccountOption[] {
  return listed.length > FILTER_ABOVE ? filterAccounts(listed, query) : listed;
}

/**
 * What Save sends. Only listed accounts are sent, so a tick nobody can see is never saved, and
 * "every account" sends none.
 */
export function channelFormInput(
  channel: SlackChannelRow | null,
  listed: SlackAccountOption[],
  fields: { name: string; url: string; coverage: SlackCoverage; ticked: ReadonlySet<string> },
): SaveSlackChannelInput {
  const url = fields.url.trim();
  return {
    ...(channel ? { id: channel.id, revision: channel.revision } : {}),
    name: fields.name,
    ...(url ? { url } : {}),
    coverage: fields.coverage,
    accountIds:
      fields.coverage === "every"
        ? []
        : listed.filter((a) => fields.ticked.has(a.accountId)).map((a) => a.accountId),
  };
}

export function SlackChannelForm({
  accounts,
  channel,
  onDone,
}: {
  accounts: SlackAccountOption[];
  channel: SlackChannelRow | null;
  onDone(): void;
}) {
  const router = useRouter();
  const { busy, result, run } = useSlackAction();
  const announce = useSlackAnnounce();
  const nameId = useId();
  const coverageName = useId();
  // The channel as it was when the form opened, and what Save is checked against. A page refresh
  // hands down a newer revision, and sending that one with the old ticks would silently overwrite
  // another admin's change.
  const [opened] = useState(() => channel);
  const [name, setName] = useState(opened?.name ?? "");
  const [url, setUrl] = useState("");
  const [coverage, setCoverage] = useState<SlackCoverage>(opened?.coverage ?? "selected");
  const [ticked, setTicked] = useState<ReadonlySet<string>>(() => new Set(opened?.accountIds));
  const [query, setQuery] = useState("");

  const listed = listedAccounts(accounts, opened?.accountIds ?? []);
  const searchable = listed.length > FILTER_ABOVE;
  const shown = shownAccounts(listed, query);
  const chosen = listed.filter((a) => ticked.has(a.accountId)).length;

  const tick = (accountId: string, on: boolean) => {
    const next = new Set(ticked);
    if (on) next.add(accountId);
    else next.delete(accountId);
    setTicked(next);
  };

  return (
    <form
      noValidate
      aria-label={opened ? `Edit ${opened.name}` : "Add channel"}
      onSubmit={(e) => {
        e.preventDefault();
        if (busy) return;
        const input = channelFormInput(opened, listed, { name, url, coverage, ticked });
        run(
          () => saveSlackChannel(input),
          (r) => {
            if (!r.ok) return;
            announce({ ok: true, message: "Channel saved." });
            onDone();
            router.refresh();
          },
        );
      }}
      className="rounded-lg border border-line bg-surface-2 p-3"
    >
      <fieldset disabled={busy} className="flex min-w-0 flex-col gap-3">
        <div className="space-y-1">
          <label htmlFor={nameId} className="block text-xs font-medium text-fg">
            Name
          </label>
          <input
            id={nameId}
            type="text"
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
            className={FIELD_CLASS}
          />
        </div>
        <SlackUrlField
          label="Webhook URL"
          value={url}
          onChange={setUrl}
          hint={opened ? "Saved. Leave empty to keep it." : undefined}
        />
        <fieldset className="min-w-0 space-y-2">
          <legend className="mb-1 text-xs font-medium text-fg">Gets briefs for</legend>
          <label className="flex items-center gap-2 text-sm text-fg">
            <input
              type="radio"
              name={coverageName}
              checked={coverage === "selected"}
              onChange={() => setCoverage("selected")}
            />
            Only these accounts
          </label>
          {coverage === "selected" ? (
            <div className="space-y-2 pl-6">
              {searchable ? (
                <input
                  type="search"
                  aria-label="Search accounts"
                  placeholder="Search accounts"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  // Enter here would save a half-made choice.
                  onKeyDown={(e) => {
                    if (e.key === "Enter") e.preventDefault();
                  }}
                  className={FIELD_CLASS}
                />
              ) : null}
              <p className="text-xs text-fg-muted">{`${chosen} chosen`}</p>
              <ul className="max-h-60 space-y-1 overflow-y-auto">
                {shown.length === 0 ? (
                  <li className="text-xs text-fg-muted">
                    {searchable ? "No accounts match." : "No connected accounts yet."}
                  </li>
                ) : (
                  shown.map((a) => (
                    <li key={a.accountId}>
                      <label className="flex items-start gap-2 text-sm text-fg">
                        <input
                          type="checkbox"
                          className="mt-1"
                          checked={ticked.has(a.accountId)}
                          onChange={(e) => tick(a.accountId, e.target.checked)}
                        />
                        <span className="flex min-w-0 flex-wrap gap-x-2 break-words">
                          <span className="min-w-0 break-words">{a.name}</span>
                          {a.name.includes(a.accountId) ? null : (
                            <span className="text-fg-muted">{a.accountId}</span>
                          )}
                          {a.active ? null : <span className="text-fg-muted">not connected</span>}
                        </span>
                      </label>
                    </li>
                  ))
                )}
              </ul>
            </div>
          ) : null}
          <label className="flex items-center gap-2 text-sm text-fg">
            <input
              type="radio"
              name={coverageName}
              checked={coverage === "every"}
              onChange={() => setCoverage("every")}
            />
            Every account, including ones you connect later
          </label>
          <p className="pl-6 text-xs text-fg-muted">For a channel only your own team reads.</p>
        </fieldset>
        <p className="max-w-prose text-xs text-fg-muted">
          Anyone in the channel can read its briefs. This week&apos;s brief for each account you add
          posts within about 10 minutes.
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" variant="accent" size="sm">
            Save
          </Button>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => {
              // After a refusal the page may be out of date, and reopening would repeat it.
              if (!result?.ok && reachedServer(result)) router.refresh();
              onDone();
            }}
          >
            Cancel
          </Button>
        </div>
        <Announcement result={result} />
      </fieldset>
    </form>
  );
}
