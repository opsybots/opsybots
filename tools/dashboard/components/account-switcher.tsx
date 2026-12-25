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

  // Only rendered for 2+ accounts (a single account shows a static chip). The value is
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
      className="w-full rounded-md border border-sidebar-line bg-sidebar px-2 py-1.5 text-xs font-medium text-sidebar-fg disabled:opacity-50"
    >
      {options.map((o) => (
        <option key={o.accountId} value={o.accountId}>
          {o.label}
        </option>
      ))}
    </select>
  );
}
