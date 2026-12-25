// SPDX-License-Identifier: Apache-2.0
"use client";

import { useState } from "react";
import { cn } from "@/lib/utils";

/** A read-only value in a code box with a Copy button — for template URLs / CLI commands
 *  a customer needs to paste. Wraps long values so the whole thing stays visible. `label` names
 *  the value for a screen reader ("Copy <label>"); without it the button says just "Copy". */
export function CopyField({ value, className, label }: { value: string; className?: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className={cn("flex items-start gap-1.5", className)}>
      <code className="min-w-0 flex-1 whitespace-pre-wrap wrap-break-word rounded-lg border border-line bg-surface-2 px-2 py-1.5 text-[0.6875rem] leading-relaxed text-fg">
        {value}
      </code>
      <button
        type="button"
        aria-label={label === undefined ? undefined : `${copied ? "Copied" : "Copy"} ${label}`}
        onClick={() => {
          void navigator.clipboard?.writeText(value);
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        }}
        className="shrink-0 rounded-lg border border-line bg-surface px-2 py-1.5 text-[0.6875rem] font-medium text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg"
      >
        {copied ? "Copied ✓" : "Copy"}
      </button>
    </div>
  );
}
