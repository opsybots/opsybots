// SPDX-License-Identifier: Apache-2.0
"use client";

import { useEffect } from "react";
import { reportClientError } from "@/lib/observability/report-client-error";

/**
 * The boundary for an error thrown by the ROOT LAYOUT itself (#474).
 *
 * `app/error.tsx` was the only boundary in the tree, and Next does not route a root-layout error
 * through a nested boundary, so one fell through to Next's own unbranded built-in fallback with
 * no record anywhere.
 *
 * Two constraints make this file look different from every other component here, and both are
 * required rather than stylistic:
 *
 *  - It REPLACES the root layout, so it must render its own `<html>` and `<body>`. Without them
 *    the page renders nothing at all.
 *  - It must not depend on the app shell it is standing in for. Tailwind classes come from
 *    `globals.css`, which the root layout imports, and the root layout is the thing that just
 *    failed, so the styles here are inline. Same reasoning as the email templates: assume none of
 *    the surrounding machinery is available.
 *
 * The colours are the light-theme tokens hard-coded, because a CSS variable defined in a
 * stylesheet that may not have loaded is not a colour.
 */
export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    reportClientError(error, "global-error");
  }, [error]);

  return (
    <html lang="en">
      <body
        style={{
          margin: 0,
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          padding: "24px",
          background: "#f7f7f5",
          color: "#1c1c1a",
          fontFamily:
            "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif",
        }}
      >
        <main
          style={{
            width: "100%",
            maxWidth: "28rem",
            background: "#ffffff",
            border: "1px solid #e5e4e0",
            borderRadius: "16px",
            padding: "24px",
            boxShadow: "0 1px 2px rgba(0,0,0,0.04)",
          }}
        >
          <p
            style={{
              margin: 0,
              fontSize: "13px",
              fontWeight: 700,
              letterSpacing: "0.02em",
              color: "#4a4a45",
            }}
          >
            OpsyBots
          </p>
          <h1 style={{ margin: "8px 0 0", fontSize: "18px", fontWeight: 700 }}>
            Something went wrong
          </h1>
          <p style={{ margin: "8px 0 0", fontSize: "14px", color: "#4a4a45" }}>
            The page could not be loaded. This has been recorded. Try again, and if it keeps
            happening, contact support with the reference below.
          </p>
          {error.digest ? (
            <p
              style={{
                margin: "12px 0 0",
                fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
                fontSize: "12px",
                color: "#6b6b64",
              }}
            >
              reference: {error.digest}
            </p>
          ) : null}
          <button
            type="button"
            onClick={reset}
            style={{
              marginTop: "16px",
              cursor: "pointer",
              borderRadius: "8px",
              border: "1px solid #d6d5d0",
              background: "#ffffff",
              padding: "8px 14px",
              fontSize: "14px",
              fontWeight: 500,
              color: "#1c1c1a",
            }}
          >
            Try again
          </button>
        </main>
      </body>
    </html>
  );
}
