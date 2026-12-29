// SPDX-License-Identifier: Apache-2.0
"use client";

import { usePathname } from "next/navigation";
import { titleForPath } from "@/lib/nav/title";

/** The page's one h1, named from the route. */
export function PageTitle() {
  return (
    <h1 className="min-w-0 truncate text-base font-semibold leading-5 text-fg lg:shrink-0 lg:leading-6">
      {titleForPath(usePathname())}
    </h1>
  );
}
