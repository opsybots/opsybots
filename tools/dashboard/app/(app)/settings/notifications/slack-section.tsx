// SPDX-License-Identifier: Apache-2.0
"use client";

import {
  createContext,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type ReactNode,
} from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import {
  NOT_POSTED_YET,
  slackChannelNameFor,
  type SlackAccountOption,
  type SlackChannelRow,
  type SlackView,
} from "@/lib/slack/channels-view";
import {
  removeSlackChannel,
  saveSlackChannel,
  testSlackChannel,
  type SaveSlackChannelInput,
} from "./actions";
import { SlackChannelForm } from "./slack-channel-form";
import {
  Announcement,
  reachedServer,
  SlackBusyProvider,
  SlackUrlField,
  useSlackAction,
  useSlackAnnounce,
  useSlackBusy,
  type SlackAttempt,
} from "./slack-shared";

/** How many left-out accounts the line names before it folds them away. */
const NAMED_IN_LINE = 10;

const URL_LABEL = "Slack incoming webhook URL";

const STATUS: Record<SlackChannelRow["status"], { word: string; tone: string }> = {
  working: { word: "Working", tone: "text-fg" },
  "not-working": { word: "Not working", tone: "font-medium text-status-risk" },
  "not-tested": { word: "Not tested", tone: "text-fg-muted" },
  "not-posting": { word: "Not posting", tone: "text-fg-muted" },
};

/** The column widths the headings and every row share on a wide screen. */
const COLUMNS = "md:grid-cols-[minmax(0,1fr)_minmax(0,1.7fr)_7rem_6rem]";

/** The one thing that is open in the section. */
type Open = { what: "add" } | { what: "edit" | "remove"; id: string } | null;
type SetOpen = (open: Open) => void;

const openKey = (open: NonNullable<Open>) => (open.what === "add" ? "add" : `${open.what}:${open.id}`);

/** Where focus goes when the button that had it is gone. */
const SlackFocus = createContext<{
  /** Closes what is open, and focus goes back to the button that opened it. */
  close: () => void;
  /** The ref for a button that opens something. */
  returnTo: (key: string) => (el: HTMLButtonElement | null) => void;
  toHeading: () => void;
}>({ close: () => {}, returnTo: () => () => {}, toHeading: () => {} });

/** A failed test says what the problem line says, so the line waits while the message is up. */
export function problemLine(problem: string | null, result: SlackAttempt | null): string | null {
  return result && !result.ok && result.message === problem ? null : problem;
}

/** What the one-field form saves: a channel named after the account, covering only it. */
export function singleSaveInput(account: SlackAccountOption, url: string): SaveSlackChannelInput {
  return {
    name: slackChannelNameFor(account.name),
    url,
    coverage: "selected",
    accountIds: [account.accountId],
  };
}

/** What the one-field form does with a save's answer. */
export function afterSingleSave(
  r: SlackAttempt,
  { saved, refresh }: { saved: () => void; refresh: () => void },
): void {
  if (r.ok) saved();
  // After a refusal too: a save that threw may have gone through, and the page has to show it.
  if (reachedServer(r)) refresh();
}

/** A new URL for a channel, with everything else as it was. */
export function replaceUrlInput(channel: SlackChannelRow, url: string): SaveSlackChannelInput {
  const { id, revision, name, coverage, accountIds } = channel;
  return { id, revision, name, url, coverage, accountIds };
}

export function notPostingLine(names: string[]): string {
  if (names.length === 1) {
    return `1 account isn't posting to Slack: ${names[0]}. Add a channel for it, or edit one to include it.`;
  }
  const which = names.length > NAMED_IN_LINE ? "." : `: ${names.join(", ")}.`;
  return `${names.length} accounts aren't posting to Slack${which} Add a channel for them, or edit one to include them.`;
}

export function onlyEveryLine(count: number): string {
  const accounts = count === 1 ? "1 account posts" : `${count} accounts post`;
  return `${accounts} only to an "every account" channel.`;
}

export function SlackSection({ view }: { view: SlackView }) {
  const [open, setOpenState] = useState<Open>(null);
  const [notice, setNotice] = useState<SlackAttempt | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  /** The button to focus once it is back on the page. */
  const focusNext = useRef<string | null>(null);

  const setOpen: SetOpen = (next) => {
    focusNext.current = null;
    if (next) setNotice(null);
    setOpenState(next);
  };
  const focus = {
    close: () => {
      setOpen(null);
      focusNext.current = open ? openKey(open) : null;
    },
    returnTo: (key: string) => (el: HTMLButtonElement | null) => {
      if (!el || el.disabled || focusNext.current !== key) return;
      focusNext.current = null;
      el.focus();
    },
    toHeading: () => heading.current?.focus(),
  };

  // A save can turn one view into another, taking the focused button with it.
  const kind = useRef(view.kind);
  useEffect(() => {
    if (kind.current === view.kind) return;
    kind.current = view.kind;
    if (document.activeElement === document.body) heading.current?.focus();
  }, [view.kind]);

  return (
    <SlackBusyProvider announce={setNotice}>
      <SlackFocus.Provider value={focus}>
        <section className="flex flex-col gap-3 rounded-xl border border-line bg-surface p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 ref={heading} tabIndex={-1} className="text-sm font-medium text-fg outline-hidden">
              {view.kind === "list" ? "Slack channels" : "Slack"}
            </h3>
            {view.kind === "list" && open?.what !== "add" ? (
              <AddButton variant="outline" onClick={() => setOpen({ what: "add" })}>
                Add channel
              </AddButton>
            ) : null}
          </div>
          <Announcement result={notice} />
          {view.kind === "no-accounts" ? (
            <>
              <p className="text-xs text-fg-muted">
                Connect an AWS account first. Its weekly brief can then post to a Slack channel.
              </p>
              <Link
                href="/accounts/connect"
                className="self-start text-xs font-medium text-accent hover:underline"
              >
                Connect an AWS account
              </Link>
            </>
          ) : view.kind === "single" ? (
            view.channel ? (
              <SingleChannel
                account={view.account}
                channel={view.channel}
                open={open}
                setOpen={setOpen}
              />
            ) : (
              <SingleSetup account={view.account} />
            )
          ) : (
            <ChannelList view={view} open={open} setOpen={setOpen} />
          )}
        </section>
      </SlackFocus.Provider>
    </SlackBusyProvider>
  );
}

/** "Add channel" and "Add another channel". */
function AddButton({
  variant,
  onClick,
  children,
}: {
  variant: "outline" | "ghost";
  onClick: () => void;
  children: ReactNode;
}) {
  const busy = useSlackBusy();
  const { returnTo } = useContext(SlackFocus);
  return (
    <Button
      ref={returnTo("add")}
      type="button"
      variant={variant}
      size="sm"
      disabled={busy}
      onClick={onClick}
    >
      {children}
    </Button>
  );
}

function SingleSetup({ account }: { account: SlackAccountOption }) {
  const router = useRouter();
  const { busy, result, run } = useSlackAction();
  const announce = useSlackAnnounce();
  const { toHeading } = useContext(SlackFocus);
  const [url, setUrl] = useState("");
  return (
    <form
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        if (busy) return;
        run(
          () => saveSlackChannel(singleSaveInput(account, url)),
          (r) =>
            afterSingleSave(r, {
              saved: () => {
                setUrl("");
                announce({ ok: true, message: "Channel saved." });
                toHeading();
              },
              refresh: () => router.refresh(),
            }),
        );
      }}
    >
      <fieldset disabled={busy} className="flex min-w-0 flex-col gap-2">
        <p className="text-xs text-fg-muted">{`Post ${account.name}'s weekly brief to a Slack channel.`}</p>
        <div className="flex flex-wrap items-end gap-2">
          <SlackUrlField label={URL_LABEL} value={url} onChange={setUrl} />
          <Button type="submit" variant="accent" size="sm">
            Save
          </Button>
        </div>
        <p className="text-xs text-fg-muted">
          Anyone in the channel can read the brief. This week&apos;s posts within about 10 minutes.
        </p>
        <Announcement result={result} />
      </fieldset>
    </form>
  );
}

/** Replace URL, in place of a channel's buttons. */
export function ReplaceUrlForm({
  channel,
  onDone,
}: {
  channel: SlackChannelRow;
  onDone: () => void;
}) {
  const router = useRouter();
  const { busy, result, run } = useSlackAction();
  const announce = useSlackAnnounce();
  // As it was when the form opened, so a change another admin made since is refused, not undone.
  const [opened] = useState(() => channel);
  const [url, setUrl] = useState("");
  const blank = !url.trim();
  return (
    <form
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        // A blank URL would keep the saved one and look like a replacement.
        if (busy || blank) return;
        run(
          () => saveSlackChannel(replaceUrlInput(opened, url)),
          (r) => {
            if (!r.ok) return;
            announce({ ok: true, message: "Channel saved." });
            onDone();
            router.refresh();
          },
        );
      }}
    >
      <fieldset disabled={busy} className="flex min-w-0 flex-col gap-2">
        <SlackUrlField label={URL_LABEL} value={url} onChange={setUrl} autoFocus />
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" variant="accent" size="sm" disabled={blank}>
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

export function RemoveConfirm({
  name,
  disabled,
  onConfirm,
  onCancel,
}: {
  name: string;
  disabled: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const id = useId();
  const question = useRef<HTMLParagraphElement>(null);
  // It takes the place of the button that had focus.
  useEffect(() => question.current?.focus(), []);
  return (
    <div className="space-y-2 rounded-lg border border-line bg-surface-2 px-3 py-2">
      <p id={id} ref={question} tabIndex={-1} className="break-words text-xs text-fg outline-hidden">
        {`Stop posting to "${name}" and delete its webhook URL?`}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="text-status-risk"
          disabled={disabled}
          aria-describedby={id}
          onClick={onConfirm}
        >
          Remove channel
        </Button>
        <Button type="button" variant="ghost" size="sm" disabled={disabled} onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

/**
 * A channel's problem, its buttons or the question Remove asks first, and what the last test
 * answered. The buttons are away while its edit form is open: "Send test message" tests the saved
 * URL, not the one being typed.
 */
export function ChannelButtons({
  channel,
  editLabel,
  open,
  setOpen,
  describedBy,
}: {
  channel: SlackChannelRow;
  editLabel: "Edit" | "Replace URL";
  open: Open;
  setOpen: SetOpen;
  describedBy?: string;
}) {
  const router = useRouter();
  const { busy, result, run, clear } = useSlackAction();
  const announce = useSlackAnnounce();
  const { close, returnTo, toHeading } = useContext(SlackFocus);
  const isOpen = (what: "edit" | "remove") => open?.what === what && open.id === channel.id;
  const show = (what: "edit" | "remove") => {
    clear();
    setOpen({ what, id: channel.id });
  };
  const problem = problemLine(channel.problem, result);

  const remove = () => {
    setOpen(null);
    // The row is about to go.
    toHeading();
    run(
      () => removeSlackChannel(channel.id),
      (r) => {
        // Said by the section. A refusal refreshes too, because the row may be gone.
        announce(r.ok ? { ok: true, message: "Channel removed." } : r);
        if (reachedServer(r)) router.refresh();
      },
      { keep: false },
    );
  };

  return (
    <>
      {problem ? <p className="max-w-prose text-xs text-status-risk">{problem}</p> : null}
      {isOpen("remove") ? (
        <RemoveConfirm name={channel.name} disabled={busy} onCancel={close} onConfirm={remove} />
      ) : isOpen("edit") ? null : (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={busy}
            aria-describedby={describedBy}
            onClick={() => {
              // Leaves any open form alone, with what's typed in it. A failed test changes the
              // status too, so this refreshes either way.
              run(
                () => testSlackChannel(channel.id),
                (r) => {
                  if (reachedServer(r)) router.refresh();
                },
              );
            }}
          >
            Send test message
          </Button>
          <Button
            ref={returnTo(`edit:${channel.id}`)}
            type="button"
            variant="outline"
            size="sm"
            disabled={busy}
            aria-describedby={describedBy}
            onClick={() => show("edit")}
          >
            {editLabel}
          </Button>
          <Button
            ref={returnTo(`remove:${channel.id}`)}
            type="button"
            variant="ghost"
            size="sm"
            className="text-status-risk"
            disabled={busy}
            aria-describedby={describedBy}
            onClick={() => show("remove")}
          >
            Remove
          </Button>
        </div>
      )}
      <Announcement result={result} />
    </>
  );
}

function SingleChannel({
  account,
  channel,
  open,
  setOpen,
}: {
  account: SlackAccountOption;
  channel: SlackChannelRow;
  open: Open;
  setOpen: SetOpen;
}) {
  const { close } = useContext(SlackFocus);
  const posted =
    channel.lastPosted === NOT_POSTED_YET
      ? "Nothing posted yet."
      : `Last posted ${channel.lastPosted}.`;
  const status = STATUS[channel.status];
  // A channel keeps the name it was created with, and the Overview names it by that.
  const where =
    channel.name === slackChannelNameFor(account.name)
      ? ""
      : ` to the Slack channel ${channel.name}`;
  return (
    <div className="flex flex-col gap-2">
      <p className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-sm">
        <span className="min-w-0 break-words text-fg">{`Posting ${account.name}'s brief${where}. ${posted}`}</span>
        <span className={`text-xs ${status.tone}`}>{status.word}</span>
      </p>
      <ChannelButtons
        key={channel.id}
        channel={channel}
        editLabel="Replace URL"
        open={open}
        setOpen={setOpen}
      />
      {open?.what === "edit" && open.id === channel.id ? (
        <ReplaceUrlForm channel={channel} onDone={close} />
      ) : null}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-fg-muted">
          Accounts you connect later won&apos;t post here unless you add them.
        </p>
        {open?.what === "add" ? null : (
          <AddButton variant="ghost" onClick={() => setOpen({ what: "add" })}>
            Add another channel
          </AddButton>
        )}
      </div>
      {open?.what === "add" ? (
        <SlackChannelForm accounts={[account]} channel={null} onDone={close} />
      ) : null}
    </div>
  );
}

function Names({ label, names }: { label: string; names: string[] }) {
  return (
    <details className="text-xs text-fg-muted">
      <summary className="cursor-pointer font-medium">{label}</summary>
      <ul className="mt-1 max-h-60 overflow-y-auto break-words">
        {names.map((name) => (
          <li key={name}>{name}</li>
        ))}
      </ul>
    </details>
  );
}

/** One column of a row, with the label that shows when the columns don't. */
function Cell({
  label,
  id,
  className,
  valueClass,
  children,
}: {
  label: string;
  id?: string;
  className?: string;
  valueClass?: string;
  children: string;
}) {
  return (
    <div className={cn("flex min-w-0 gap-2 md:block", className)}>
      <dt className="shrink-0 font-normal text-fg-muted md:sr-only">{label}</dt>
      <dd id={id} className={cn("min-w-0 break-words", valueClass)}>
        {children}
      </dd>
    </div>
  );
}

function ChannelItem({
  channel,
  accounts,
  open,
  setOpen,
}: {
  channel: SlackChannelRow;
  accounts: SlackAccountOption[];
  open: Open;
  setOpen: SetOpen;
}) {
  const nameId = useId();
  const { close } = useContext(SlackFocus);
  const status = STATUS[channel.status];
  return (
    <li data-channel className="flex flex-col gap-2 py-3">
      <dl className={`grid gap-x-3 gap-y-1 text-sm text-fg ${COLUMNS}`}>
        <Cell label="Channel" id={nameId} className="font-medium">
          {channel.name}
        </Cell>
        <Cell label="Gets briefs for">{channel.getsBriefsFor}</Cell>
        <Cell label="Last posted">{channel.lastPosted}</Cell>
        <Cell label="Status" valueClass={status.tone}>
          {status.word}
        </Cell>
      </dl>
      <ChannelButtons
        channel={channel}
        editLabel="Edit"
        open={open}
        setOpen={setOpen}
        describedBy={nameId}
      />
      {open?.what === "edit" && open.id === channel.id ? (
        <SlackChannelForm accounts={accounts} channel={channel} onDone={close} />
      ) : null}
    </li>
  );
}

function ChannelList({
  view,
  open,
  setOpen,
}: {
  view: Extract<SlackView, { kind: "list" }>;
  open: Open;
  setOpen: SetOpen;
}) {
  const { close } = useContext(SlackFocus);
  const { accounts, channels, notPosting, onlyEvery } = view;
  return (
    <>
      {channels.length === 0 ? (
        <p className="text-xs text-fg-muted">
          No Slack channels yet. A channel can get every account&apos;s brief, or only the accounts
          you choose.
        </p>
      ) : null}
      {open?.what === "add" ? (
        <SlackChannelForm accounts={accounts} channel={null} onDone={close} />
      ) : null}
      {notPosting.length ? (
        <div className="space-y-1">
          <p className="max-w-prose break-words text-xs text-fg">{notPostingLine(notPosting)}</p>
          {notPosting.length > NAMED_IN_LINE ? (
            <Names label="Show them" names={notPosting} />
          ) : null}
        </div>
      ) : null}
      {channels.length ? (
        <div>
          {/* Every value carries its own label, so these are for the eye only. */}
          <div
            aria-hidden="true"
            className={`hidden gap-x-3 border-b border-line pb-1 text-xs text-fg-muted md:grid ${COLUMNS}`}
          >
            <span>Channel</span>
            <span>Gets briefs for</span>
            <span>Last posted</span>
            <span>Status</span>
          </div>
          <ul className="divide-y divide-line-subtle">
            {channels.map((c) => (
              <ChannelItem
                key={c.id}
                channel={c}
                accounts={accounts}
                open={open}
                setOpen={setOpen}
              />
            ))}
          </ul>
        </div>
      ) : null}
      {onlyEvery.length ? (
        <div className="space-y-1">
          <p className="text-xs text-fg">{onlyEveryLine(onlyEvery.length)}</p>
          <Names label={onlyEvery.length === 1 ? "Show it" : "Show them"} names={onlyEvery} />
        </div>
      ) : null}
    </>
  );
}
