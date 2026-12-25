// SPDX-License-Identifier: Apache-2.0
import Link from "next/link";
import { appPath } from "@/lib/front-door";

export function Brand() {
  return (
    <Link href="/" className="flex items-center gap-2 text-sm font-bold tracking-tight">
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src={appPath("/brand/opsybot-mark.svg")} alt="" aria-hidden className="h-7 w-auto" />
      <span>
        Opsy<span className="text-accent">Bots</span>
      </span>
    </Link>
  );
}
