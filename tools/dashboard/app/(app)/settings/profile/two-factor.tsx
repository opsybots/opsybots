// SPDX-License-Identifier: Apache-2.0
"use client";
import { useState, useTransition } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { disableMyTotp } from "./actions";

export function TwoFactor({ enabled }: { enabled: boolean }) {
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, startTransition] = useTransition();
  const router = useRouter();

  return (
    <div className="space-y-2">
      <div className="text-sm font-medium text-fg">Two-factor authentication</div>
      {enabled ? (
        <>
          <p className="max-w-prose text-xs text-fg-muted">
            On. Your authenticator app is required when you sign in.
          </p>
          {confirming ? (
            <div className="space-y-2">
              <p className="max-w-prose text-xs text-status-risk">
                Turning this off means your password alone can sign in to this account.
              </p>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={pending}
                  onClick={() => {
                    setError(null);
                    startTransition(async () => {
                      const r = await disableMyTotp();
                      if (r.ok) {
                        setConfirming(false);
                        router.refresh();
                      } else {
                        setError(r.message);
                        setConfirming(false);
                      }
                    });
                  }}
                  className="rounded-md border border-line px-3 py-1.5 text-sm font-medium text-fg disabled:opacity-50"
                >
                  {pending ? "Turning off" : "Yes, turn off two-factor"}
                </button>
                <button
                  type="button"
                  onClick={() => setConfirming(false)}
                  className="text-sm text-fg-muted"
                >
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setConfirming(true)}
              className="rounded-md border border-line px-3 py-1.5 text-sm font-medium text-fg"
            >
              Turn off two-factor
            </button>
          )}
        </>
      ) : (
        <>
          <p className="max-w-prose text-xs text-fg-muted">
            Off. Add an authenticator app so a stolen password is not enough to sign in.
          </p>
          <Link
            href="/mfa"
            className="inline-block rounded-md border border-line px-3 py-1.5 text-sm font-medium text-fg"
          >
            Set up two-factor
          </Link>
        </>
      )}
      {error ? <p className="text-xs text-status-risk">{error}</p> : null}
    </div>
  );
}
