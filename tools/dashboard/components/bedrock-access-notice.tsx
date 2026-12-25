// SPDX-License-Identifier: Apache-2.0
import type { ReactNode } from "react";
import { remediationFor, type BedrockAccessCause } from "@/lib/aws/bedrock-access";

/**
 * The one rendering of a Bedrock denial, shared by the connect wizard and the account surface.
 *
 * No "use client" and no hooks, deliberately: it is presentational, so it renders inside the
 * wizard's client tree and inside a server-rendered account page without a second copy. Callers
 * pass their own action into `children` (the wizard's recheck button, a link elsewhere).
 *
 * Attention, never risk. The account is connected and its findings are still delivered; they are
 * just weaker than the customer thinks. Colouring this like an outage would teach people to
 * ignore the colour that means one.
 */
export function BedrockAccessNotice({
  cause,
  region,
  children,
}: {
  cause: BedrockAccessCause;
  region: string;
  children?: ReactNode;
}) {
  if (cause === "ok" || !region) return null;
  const r = remediationFor(cause, region);
  return (
    <div className="rounded-md border border-status-attention/40 bg-status-attention/10 p-4 text-sm">
      <p className="font-semibold">{r.title}</p>
      <p className="mt-1 text-fg-muted">{r.body}</p>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        {r.consoleUrl ? (
          <a
            href={r.consoleUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="font-semibold underline"
          >
            Open the Bedrock console ↗
          </a>
        ) : null}
        {children}
      </div>
    </div>
  );
}
