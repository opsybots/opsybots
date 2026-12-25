// SPDX-License-Identifier: Apache-2.0
import { Sidebar } from "@/components/sidebar/sidebar";
import { AppNav } from "@/components/sidebar/app-nav";
import { TopBar } from "@/components/top-bar";

/**
 * The authenticated app chrome — rail + top bar + content well — WITHOUT the (app) membership
 * gate. Used by authenticated routes that live outside the (app) group (so someone with no
 * membership can reach them without a redirect loop) but should still feel like the app: /mfa and /support.
 */
export function AppShell({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen md:flex">
      <AppNav>
        <Sidebar />
      </AppNav>
      <div className="flex min-h-screen min-w-0 flex-1 flex-col">
        <TopBar />
        <main className="mx-auto w-full max-w-6xl flex-1 px-6 py-6 2xl:max-w-7xl 3xl:max-w-[100rem] 3xl:px-8 3xl:py-8">{children}</main>
      </div>
    </div>
  );
}
