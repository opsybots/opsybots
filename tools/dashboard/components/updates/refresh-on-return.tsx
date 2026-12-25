// SPDX-License-Identifier: Apache-2.0
"use client";
import { useEffect } from "react";
import { useRouter } from "next/navigation";

/** Coming back to a tab fires both the visibility and the focus event; inside this gap they are one return. */
const SAME_RETURN_MS = 2_000;

/**
 * Re-reads the page when the admin comes back to its tab (the tab becomes visible again, or its window
 * takes the focus back) and, when `everyMs` is given, every `everyMs` while it is mounted
 * (customer-edition check-in and updates spec 4.7, "Progress and failures"). Settings, Updates mounts
 * it whenever step 1 has a target, because Open in AWS opens the console in a new tab and the update
 * starts there: a page that re-read itself only once it had seen "in progress" would never notice.
 * Renders nothing.
 */
export function RefreshOnReturn({ everyMs }: { everyMs: number | null }) {
  const router = useRouter();
  useEffect(() => {
    let last = -Infinity;
    const refresh = () => {
      last = Date.now();
      router.refresh();
    };
    const onReturn = () => {
      if (Date.now() - last >= SAME_RETURN_MS) refresh();
    };
    const onVisibility = () => {
      if (document.visibilityState === "visible") onReturn();
    };
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("focus", onReturn);
    const timer = everyMs === null ? null : setInterval(refresh, everyMs);
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("focus", onReturn);
      if (timer !== null) clearInterval(timer);
    };
  }, [router, everyMs]);
  return null;
}
