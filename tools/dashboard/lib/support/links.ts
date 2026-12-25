// SPDX-License-Identifier: Apache-2.0
/**
 * The customer edition's help links (customer-edition spec 4.8), in one module so everything
 * that points a customer at help reads the same values.
 *
 * All are user-initiated: rendering them makes no request, so the only request an install makes to
 * OpsyBots is the daily download of the public release list (lib/update-check/client.ts), and none
 * when the stack's CheckForUpdates is no.
 *
 * The two pages answered on 2026-12-24. The address was confirmed for sub-project A on 2026-09-27.
 */
export const SUPPORT_DOCS_URL = "https://opsybots.com/docs";
/** Every release and what changed in it, for someone whose install does not check for updates. */
export const RELEASES_URL = "https://opsybots.com/docs/releases/";
export const SUPPORT_EMAIL = "support@opsybots.com";
