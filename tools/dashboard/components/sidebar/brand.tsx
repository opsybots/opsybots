// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { appPath } from "@/lib/front-door";

/** The logo and product name, with whatever goes under the name (the workspace) as `children`. */
export function Brand({ children }: { children?: React.ReactNode }) {
  return (
    <Link href="/" className="flex min-w-0 items-center gap-2.5 text-sidebar-fg-strong">
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src={appPath("/brand/opsybot-mark.svg")} alt="" aria-hidden className="h-7 w-auto shrink-0" />
      <span className="flex min-w-0 flex-col">
        <span className="text-sm font-bold leading-5 tracking-tight">
          Opsy<span className="text-accent">Bots</span>
        </span>
        {children}
      </span>
    </Link>
  );
}
