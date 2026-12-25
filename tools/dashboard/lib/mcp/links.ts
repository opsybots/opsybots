// SPDX-License-Identifier: Apache-2.0
import { appUrl } from "@/lib/app-url";

/**
 * A link to one finding that opens on the right account. The dashboard keeps one selected account
 * in a cookie, so a plain findings link could open another account; this route selects the account
 * first, then opens the finding.
 */
export function findingLink(accountId: string, findingId: string): string {
  const q = new URLSearchParams({ account: accountId, finding: findingId });
  return appUrl(`/api/findings/open?${q.toString()}`);
}
