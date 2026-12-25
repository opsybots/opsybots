// SPDX-License-Identifier: Apache-2.0
"use client";
import { useEffect } from "react";
import { useRouter } from "next/navigation";

/**
 * Re-reads the page every `everyMs` while it is mounted (customer-edition check-in and updates spec 4.7,
 * "Progress and failures"). Settings, Updates mounts it only while the dashboard's own update is in
 * progress, so the step moves on by itself; account steps never mount it, because an account is re-read
 * only by its Check again button and the daily job. Renders nothing.
 */
export function AutoRefresh({ everyMs }: { everyMs: number }) {
  const router = useRouter();
  useEffect(() => {
    const timer = setInterval(() => router.refresh(), everyMs);
    return () => clearInterval(timer);
  }, [router, everyMs]);
  return null;
}
