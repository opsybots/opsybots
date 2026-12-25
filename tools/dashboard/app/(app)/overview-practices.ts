// SPDX-License-Identifier: Apache-2.0
import { cache } from "react";
import { loadLivePractices } from "@/lib/practices-load";
import { resolveRequestContext } from "@/lib/tenancy/request-context";

/**
 * The Overview's one FULL-tier read, shared by both modes for the length of one request.
 *
 * The page renders the Executive and the Technical view together and lets CSS hide one, so the
 * Technical Best Practices card and the Executive pillar tiles both need the practice rows. React's
 * request-scoped `cache` makes that one read rather than two. Each caller awaits it inside its own
 * Suspense boundary; `OverviewBody` must never call it (`app/(app)/page.test.ts`).
 */
export const loadOverviewPractices = cache(async () =>
  loadLivePractices(await resolveRequestContext()),
);
