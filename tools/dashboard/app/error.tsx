// SPDX-License-Identifier: Apache-2.0
"use client";

import { useEffect } from "react";
import { Button } from "@/components/ui/button";
import { reportClientError } from "@/lib/observability/report-client-error";

export default function Error({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  // Report before rendering anything (#474). This boundary used to call NOTHING, so a hydration
  // mismatch or a client-component null deref showed "Something went wrong" and left no trace at
  // all. In useEffect so it fires once per mount, on the client, and never during render.
  useEffect(() => {
    reportClientError(error, "error");
  }, [error]);

  // An authenticated user with no tenant membership is fail-closed via NoAccessError.
  // NOTE: Next redacts a server error's name/message in production (only `digest`
  // survives), so this friendly page reliably renders only in dev. In production the redirect to
  // /no-access (lib/entitlement/guard.ts) is what a person sees.
  const content =
    error.name === "NoAccessError" ? (
      <div className="w-full max-w-md rounded-md border border-amber-200 bg-amber-50 p-4">
        <h2 className="text-base font-semibold text-amber-900">No access</h2>
        <p className="mt-1 text-sm text-amber-800">
          Your account isn&apos;t a member of any workspace yet. Ask an administrator to grant you access.
        </p>
      </div>
    ) : (
      <div className="w-full max-w-md rounded-md border border-red-200 bg-red-50 p-4">
        <h2 className="text-base font-semibold text-red-900">Something went wrong</h2>
        <p className="mt-1 text-sm text-red-700">{error.message}</p>
        {error.digest ? (
          <p className="mt-2 font-mono text-xs text-red-600">digest: {error.digest}</p>
        ) : null}
        <div className="mt-3">
          <Button variant="outline" size="sm" onClick={reset}>
            Try again
          </Button>
        </div>
      </div>
    );

  return <div className="flex min-h-screen items-center justify-center p-6">{content}</div>;
}
