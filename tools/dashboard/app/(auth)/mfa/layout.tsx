// SPDX-License-Identifier: Apache-2.0
import { AppShell } from "@/components/sidebar/app-shell";

/**
 * /mfa is the post-login TOTP-enroll page (reached from the profile page's two-factor section).
 * It lives under (auth) but is an authenticated in-app action, so it gets the app chrome — unlike
 * its sibling login, which has no layout. Scoped here so only /mfa gets the rail.
 */
export default function MfaLayout({ children }: { children: React.ReactNode }) {
  return <AppShell>{children}</AppShell>;
}
