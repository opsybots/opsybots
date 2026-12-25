// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";

export interface Crumb {
  label: string;
  href?: string;
}

export function Breadcrumb({ items }: { items: Crumb[] }) {
  return (
    <nav className="flex flex-wrap items-center gap-1.5 text-xs text-fg-muted">
      {items.map((c, i) => (
        <span key={i} className="flex items-center gap-1.5">
          {i > 0 ? <span className="text-fg-faint">/</span> : null}
          {c.href ? (
            <Link href={c.href} className="hover:text-fg hover:underline">
              {c.label}
            </Link>
          ) : (
            <span className="text-fg">{c.label}</span>
          )}
        </span>
      ))}
    </nav>
  );
}
