// SPDX-License-Identifier: Apache-2.0
"use client";

/** What the Slack section and its channel form both use. */

import { createContext, useContext, useId, useState, useTransition, type ReactNode } from "react";

export const FIELD_CLASS =
  "w-full min-w-0 rounded-lg border border-line bg-surface px-2.5 py-1.5 text-sm text-fg focus:border-accent focus:outline-hidden focus:ring-1 focus:ring-accent";

export interface SlackAttempt {
  ok: boolean;
  message?: string;
  /** The action threw, so whether it did anything is unknown. */
  threw?: boolean;
}

/**
 * Whether the page may refresh. Not after an action that threw: with no connection, a refresh turns
 * into a full page load, and the browser's error page replaces the dashboard and the message.
 */
export function reachedServer(result: SlackAttempt | null): boolean {
  return result !== null && !result.threw;
}

export async function attemptSlackAction(action: () => Promise<SlackAttempt>): Promise<SlackAttempt> {
  try {
    return await action();
  } catch {
    return { ok: false, threw: true, message: "That didn't work. Try again." };
  }
}

/** One action at a time in the section, so nothing can close a form before its answer shows. */
const SlackSectionState = createContext<{
  busy: boolean;
  setBusy: (busy: boolean) => void;
  /** Sets the section's own message, or clears it with null. */
  announce: (result: SlackAttempt | null) => void;
}>({ busy: false, setBusy: () => {}, announce: () => {} });

export function SlackBusyProvider({
  announce,
  children,
}: {
  announce: (result: SlackAttempt | null) => void;
  children: ReactNode;
}) {
  const [busy, setBusy] = useState(false);
  return (
    <SlackSectionState.Provider value={{ busy, setBusy, announce }}>
      {children}
    </SlackSectionState.Provider>
  );
}

export function useSlackBusy(): boolean {
  return useContext(SlackSectionState).busy;
}

export function useSlackAnnounce() {
  return useContext(SlackSectionState).announce;
}

export function useSlackAction() {
  const section = useContext(SlackSectionState);
  const [pending, start] = useTransition();
  const [result, setResult] = useState<SlackAttempt | null>(null);
  /** `keep: false` for an answer that is shown somewhere else. */
  const run = (
    action: () => Promise<SlackAttempt>,
    then: (r: SlackAttempt) => void,
    { keep = true }: { keep?: boolean } = {},
  ) => {
    setResult(null);
    section.announce(null);
    section.setBusy(true);
    start(async () => {
      const r = await attemptSlackAction(action);
      section.setBusy(false);
      if (keep) setResult(r);
      then(r);
    });
  };
  return { busy: section.busy || pending, result, run, clear: () => setResult(null) };
}

export function Announcement({ result }: { result: SlackAttempt | null }) {
  return (
    <>
      {/* Always there, so a screen reader is already watching it when the message arrives. */}
      {/* Empty, it takes no space. Hiding it would take it away from the screen reader too. */}
      <p role="status" className={result?.ok && result.message ? "text-xs text-fg" : "sr-only"}>
        {result?.ok ? result.message : null}
      </p>
      {result && !result.ok ? (
        <p role="alert" className="text-xs text-status-risk">
          {result.message}
        </p>
      ) : null}
    </>
  );
}

/**
 * The webhook URL is a secret. The input has no `name`, so a submit before the page's script has
 * loaded can't put it in the address bar, and it is never filled from the server.
 */
export function SlackUrlField({
  label,
  value,
  onChange,
  hint,
  autoFocus,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  hint?: string;
  autoFocus?: boolean;
}) {
  const id = useId();
  return (
    <div className="min-w-0 flex-1 space-y-1">
      <label htmlFor={id} className="block text-xs font-medium text-fg">
        {label}
      </label>
      <input
        id={id}
        type="url"
        autoFocus={autoFocus}
        value={value}
        autoComplete="off"
        spellCheck={false}
        aria-describedby={hint ? `${id}-hint` : undefined}
        onChange={(e) => onChange(e.target.value)}
        className={FIELD_CLASS}
      />
      {hint ? (
        <p id={`${id}-hint`} className="text-xs text-fg-muted">
          {hint}
        </p>
      ) : null}
    </div>
  );
}

