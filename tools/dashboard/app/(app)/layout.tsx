// SPDX-License-Identifier: Apache-2.0
import { Suspense } from "react";
import { getCallerIdentity } from "@/lib/aws/sts";
import { resolveRequestContext } from "@/lib/tenancy/request-context";
import { requireTenantAccess } from "@/lib/entitlement/guard";
import { UpdateNotice } from "@/components/update-notice";
import { Sidebar } from "@/components/sidebar/sidebar";
import { AppNav } from "@/components/sidebar/app-nav";
import { TopBar } from "@/components/top-bar";

async function AccountFooter() {
  // resolveRequestContext requires a session; with none it throws, so hide this
  // (purely informational) footer rather than erroring the page. Any failure
  // leaves the footer out, so the catch is deliberately generic.
  try {
    const ctx = await resolveRequestContext();
    const id = await getCallerIdentity(ctx);
    return (
      <footer className="technical-only border-t border-line bg-surface px-6 py-3 text-xs text-fg-muted">
        <div className="mx-auto flex max-w-6xl items-center justify-between font-mono 2xl:max-w-7xl 3xl:max-w-[100rem]">
          <span>
            bucket: <span className="text-fg">{ctx.bucket}</span>
          </span>
          <span>
            region: <span className="text-fg">{ctx.region}</span>
          </span>
          <span>
            account: <span className="text-fg">{id.account_id ?? ctx.accountId ?? "(unknown)"}</span>
          </span>
          <span title={id.arn ?? ""}>
            identity: <span className="text-fg">{id.arn ? id.arn.split("/").pop() : "(unknown)"}</span>
          </span>
        </div>
      </footer>
    );
  } catch {
    return null;
  }
}

// Single chokepoint for the membership gate + home of the authenticated app chrome
// (header/toggles/footer). An authenticated user with no tenant is redirected to /no-access.
// /api/*, (auth) and /no-access sit OUTSIDE this group, so there are no redirect loops.
export default async function AppLayout({ children }: { children: React.ReactNode }) {
  await requireTenantAccess();
  return (
    <div className="min-h-screen md:flex">
      <AppNav>
        <Sidebar />
      </AppNav>
      <div className="flex min-h-screen min-w-0 flex-1 flex-col">
        <TopBar />
        {/* Admins only, and it decides for itself; it reads the database, so it streams in its own
            boundary and never holds the page (check-in and updates spec 4.7, "The notice"). */}
        <Suspense fallback={null}>
          <UpdateNotice />
        </Suspense>
        <main className="mx-auto w-full max-w-6xl flex-1 px-6 py-6 2xl:max-w-7xl 3xl:max-w-[100rem] 3xl:px-8 3xl:py-8">{children}</main>
        <Suspense fallback={null}>
          <AccountFooter />
        </Suspense>
      </div>
    </div>
  );
}
