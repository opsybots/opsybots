// SPDX-License-Identifier: Apache-2.0
"use client";

import { useEffect } from "react";
import { Button } from "@/components/ui/button";
import { reportClientError } from "@/lib/observability/report-client-error";
import { boundaryCopy } from "@/lib/errors/boundary-copy";

/**
 * The boundary for errors thrown INSIDE the authenticated app group.
 *
 * `app/error.tsx` sits above `(app)/layout.tsx`, so anything it catches has already lost the
 * sidebar: the user lands on a full-screen error with no way to navigate anywhere else, and a
 * Try again button that cannot help when the cause is a revoked role. This boundary renders
 * inside the shell instead, so the rest of the app stays reachable.
 */
export default function AppError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    reportClientError(error, "error");
  }, [error]);

  const copy = boundaryCopy(error);

  return (
    <div className="rounded-2xl border border-line bg-surface p-6 shadow-xs">
      <h2 className="text-base font-semibold text-fg">{copy.title}</h2>
      <p className="mt-2 max-w-prose text-sm text-fg-muted">{copy.body}</p>
      {copy.hint ? <p className="mt-2 max-w-prose text-sm text-fg-muted">{copy.hint}</p> : null}
      {error.digest ? (
        <p className="mt-3 font-mono text-xs text-fg-faint">reference: {error.digest}</p>
      ) : null}
      <div className="mt-4">
        <Button variant="outline" size="sm" onClick={reset}>
          Try again
        </Button>
      </div>
    </div>
  );
}
