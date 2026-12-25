// SPDX-License-Identifier: Apache-2.0
import { AppShell } from "@/components/sidebar/app-shell";

/**
 * Support sits OUTSIDE the (app) group on purpose: the (app) layout redirects a signed-in user with
 * no membership away, and support is exactly what such a person may need.
 *
 * It adds NO guard of its own: /support has no side effects to protect.
 */
export default function SupportLayout({ children }: { children: React.ReactNode }) {
  return <AppShell>{children}</AppShell>;
}
