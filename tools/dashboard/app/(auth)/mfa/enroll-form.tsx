// SPDX-License-Identifier: Apache-2.0
"use client";

import { useActionState, useEffect, useState } from "react";
import { beginEnrollAction, confirmEnrollAction, type EnrollResult } from "./actions";

type Enroll = { secret: string; qrDataUrl: string };

export function EnrollForm() {
  const [enroll, setEnroll] = useState<Enroll | null>(null);
  const [beginError, setBeginError] = useState<string | null>(null);
  const [showSecret, setShowSecret] = useState(false);
  const [result, action, pending] = useActionState<EnrollResult | null, FormData>(
    confirmEnrollAction,
    null,
  );

  useEffect(() => {
    void beginEnrollAction().then((r) => {
      if ("secret" in r) setEnroll(r);
      else setBeginError(r.error);
    });
  }, []);

  if (result?.status === "ok") {
    return (
      <div className="rounded-xl border border-line bg-surface p-6 text-center shadow-xs">
        <p className="text-sm font-medium text-fg">✓ Two-factor authentication is enabled.</p>
        <p className="mt-1 text-xs text-fg-muted">
          You&apos;ll be asked for a code from your authenticator app when you sign in.
        </p>
      </div>
    );
  }
  if (beginError) return <p className="text-sm text-status-risk">{beginError}</p>;

  return (
    <form action={action} className="w-full space-y-4">
      <ol className="space-y-1 text-sm text-fg-muted">
        <li>1. Scan the QR code with an authenticator app (Google Authenticator, 1Password, Authy…).</li>
        <li>2. Enter the 6-digit code it shows to confirm.</li>
      </ol>

      <div className="flex flex-col items-center gap-3 rounded-xl border border-line bg-surface p-4 shadow-xs">
        {enroll ? (
          // eslint-disable-next-line @next/next/no-img-element -- data-URL QR, not a remote asset
          <img
            src={enroll.qrDataUrl}
            alt="Authenticator setup QR code"
            width={180}
            height={180}
            className="rounded-lg bg-white p-1"
          />
        ) : (
          <div className="flex h-[180px] w-[180px] items-center justify-center text-xs text-fg-muted">
            Loading…
          </div>
        )}
        <button
          type="button"
          onClick={() => setShowSecret((s) => !s)}
          className="text-xs font-medium text-accent-text hover:underline"
        >
          {showSecret ? "Hide key" : "Can't scan? Enter the key manually"}
        </button>
        {showSecret ? (
          <code className="block w-full break-all rounded-lg border border-line bg-surface-2 p-2 text-center text-xs text-fg">
            {enroll?.secret ?? "loading…"}
          </code>
        ) : null}
      </div>

      <label className="block text-sm">
        <span className="text-xs font-medium text-fg">Authenticator code</span>
        <input
          name="code"
          inputMode="numeric"
          autoComplete="one-time-code"
          required
          placeholder="123456"
          className="mt-1 w-full rounded-lg border border-line bg-surface px-2.5 py-1.5 text-sm text-fg focus:border-accent focus:outline-hidden focus:ring-1 focus:ring-accent"
        />
      </label>

      {result?.status === "error" ? (
        <p className="text-sm text-status-risk">{result.message}</p>
      ) : null}

      <button
        type="submit"
        disabled={pending || !enroll}
        className="w-full rounded-md bg-accent px-3 py-2 text-sm font-medium text-accent-fg transition-colors hover:bg-accent/90 disabled:opacity-50"
      >
        {pending ? "Verifying…" : "Enable two-factor"}
      </button>
    </form>
  );
}
