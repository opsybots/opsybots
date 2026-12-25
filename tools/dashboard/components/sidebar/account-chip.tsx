// SPDX-License-Identifier: Apache-2.0
import { cn } from "@/lib/utils";

/** Static, non-interactive account-context label for the top of the rail — shown
 *  when there is no account dropdown to render (a tenant with no accounts). */
export function AccountChip({ label, muted }: { label: string; muted?: boolean }) {
  return (
    <div
      className={cn(
        "truncate rounded-md border border-sidebar-line px-2.5 py-1.5 text-xs font-medium",
        muted ? "text-sidebar-muted" : "text-sidebar-fg",
      )}
    >
      {label}
    </div>
  );
}
