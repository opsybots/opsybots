// SPDX-License-Identifier: Apache-2.0
"use client";
import { useState, useTransition } from "react";
import { changeMyPassword } from "./actions";

export function PasswordForm() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [pending, startTransition] = useTransition();

  const mismatch = confirm.length > 0 && next !== confirm;

  return (
    <form
      className="space-y-2"
      onSubmit={(e) => {
        e.preventDefault();
        setError(null);
        setSaved(false);
        if (next !== confirm) {
          setError("The new passwords do not match.");
          return;
        }
        startTransition(async () => {
          const r = await changeMyPassword(current, next);
          if (r.ok) {
            setSaved(true);
            setCurrent("");
            setNext("");
            setConfirm("");
          } else {
            setError(r.message);
          }
        });
      }}
    >
      <div className="text-sm font-medium text-fg">Password</div>
      <p className="text-xs text-fg-muted">
        At least 12 characters, with an uppercase letter, a lowercase letter, and a number.
      </p>
      <div className="max-w-sm space-y-2">
        <input
          aria-label="Current password"
          type="password"
          autoComplete="current-password"
          placeholder="Current password"
          value={current}
          onChange={(e) => setCurrent(e.target.value)}
          className="w-full rounded-md border border-line bg-surface px-2.5 py-1.5 text-sm text-fg"
        />
        <input
          aria-label="New password"
          type="password"
          autoComplete="new-password"
          placeholder="New password"
          value={next}
          onChange={(e) => setNext(e.target.value)}
          className="w-full rounded-md border border-line bg-surface px-2.5 py-1.5 text-sm text-fg"
        />
        <input
          aria-label="Confirm new password"
          type="password"
          autoComplete="new-password"
          placeholder="Confirm new password"
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          className="w-full rounded-md border border-line bg-surface px-2.5 py-1.5 text-sm text-fg"
        />
        <button
          type="submit"
          disabled={pending || !current || !next || mismatch}
          className="rounded-md border border-line px-3 py-1.5 text-sm font-medium text-fg disabled:opacity-50"
        >
          {pending ? "Changing" : "Change password"}
        </button>
      </div>
      {mismatch ? <p className="text-xs text-status-risk">The new passwords do not match.</p> : null}
      {error ? <p className="text-xs text-status-risk">{error}</p> : null}
      {saved ? <p className="text-xs text-fg-muted">Password changed.</p> : null}
    </form>
  );
}
