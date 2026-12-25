// SPDX-License-Identifier: Apache-2.0
"use client";

import Link from "next/link";
import { Button } from "@/components/ui/button";
import { useSuppressFromFinding } from "./suppress-from-finding";
import type { Finding } from "@/lib/schema/findings";

// Both are for editors: a viewer's page mounts no provider, so they render nothing.

export function SuppressAction({ f, agentId }: { f: Finding; agentId: string }) {
  const ctx = useSuppressFromFinding();
  if (!ctx) return null;
  return (
    <Button type="button" variant="outline" onClick={() => ctx.open(f, agentId)}>
      Suppress
    </Button>
  );
}

/** For a suppressed finding: widening a suppression means editing it, not adding another. */
export function ChangeSuppression({ agentId }: { agentId: string }) {
  if (!useSuppressFromFinding()) return null;
  return (
    <Link
      href={`/agents/${agentId}/suppressions`}
      className="inline-flex min-h-6 items-center text-sm font-medium text-accent-text hover:underline"
    >
      Change
    </Link>
  );
}
