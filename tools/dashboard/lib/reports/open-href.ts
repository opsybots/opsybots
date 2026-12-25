// SPDX-License-Identifier: Apache-2.0

/**
 * The link to one account's weekly report: a root-relative path that selects the account, then
 * opens the week. Imports nothing, because the jobs function builds delivered briefs with it.
 */
export function reportOpenHref(accountId: string, week: string): string {
  return `/api/reports/open?${new URLSearchParams({ account: accountId, week })}`;
}
