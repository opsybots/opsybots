// SPDX-License-Identifier: Apache-2.0
import { cn } from "@/lib/utils";

/** A copy button's words. Both share one cell, so the button keeps its width on "Copied". */
export function CopyLabel({ children, copied }: { children: string; copied: boolean }) {
  return (
    <span className="grid">
      <span
        className={cn("col-start-1 row-start-1", copied && "invisible")}
        aria-hidden={copied || undefined}
      >
        {children}
      </span>
      <span
        className={cn("col-start-1 row-start-1", !copied && "invisible")}
        aria-hidden={!copied || undefined}
      >
        Copied
      </span>
    </span>
  );
}
