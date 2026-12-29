// SPDX-License-Identifier: Apache-2.0
"use client";
import { useRouter } from "next/navigation";
import { useTransition } from "react";
import { setSelectedAccount } from "@/lib/multiaccount/select-action";
import type { AccountOption } from "@/lib/multiaccount/registry";

export function AccountSwitcher({
  options,
  selected,
}: {
  options: AccountOption[];
  selected: string | null;
}) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();

  // Only rendered for 2+ accounts (a single account is plain text). The value is
  // always a concrete account — when no cookie is set we show the first account, which
  // is exactly what the context resolver falls back to, so there's no "default" sentinel.
  if (options.length === 0) return null;
  const current = selected ?? options[0]!.accountId;

  return (
    <select
      aria-label="AWS account"
      value={current}
      disabled={pending}
      onChange={(e) => {
        const value = e.target.value;
        startTransition(async () => {
          await setSelectedAccount(value);
          router.refresh();
        });
      }}
      // Under the page title (below `lg`) it is one quiet line, so it drops the box and keeps the arrow.
      className="-ml-1 h-7 w-fit min-w-0 max-w-full truncate rounded-md bg-surface text-xs text-fg-muted disabled:opacity-50 lg:ml-0 lg:h-8 lg:max-w-64 lg:border lg:border-line lg:px-2 lg:text-sm lg:text-fg lg:hover:bg-surface-2"
    >
      {options.map((o) => (
        <option key={o.accountId} value={o.accountId}>
          {o.label}
        </option>
      ))}
    </select>
  );
}
