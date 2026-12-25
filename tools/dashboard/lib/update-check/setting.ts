// SPDX-License-Identifier: Apache-2.0
/**
 * MAY THIS INSTALL DOWNLOAD THE RELEASE LIST? (the open-source v2.0.0 design, section 4). The stack's
 * `CheckForUpdates` parameter reaches the web and jobs functions as `OPSYBOTS_CHECK_FOR_UPDATES`, and
 * this is its one reader.
 *
 * Unset or empty is on: a local run, or a template from before the setting. Any value but "yes" is off,
 * so a mistyped one sends nothing. CloudFormation accepts only "yes" and "no".
 *
 * Pure: no `server-only`, no `next/*`. The jobs bundle reaches it.
 */
export function updateChecksOn(env: Record<string, string | undefined> = process.env): boolean {
  const value = env.OPSYBOTS_CHECK_FOR_UPDATES;
  return value === undefined || value === "" || value === "yes";
}
