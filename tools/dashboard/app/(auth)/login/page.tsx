// SPDX-License-Identifier: Apache-2.0
import { LoginForm } from "./login-form";
import { safeNext } from "@/lib/auth/safe-next";

export const dynamic = "force-dynamic";

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<{ next?: string }>;
}) {
  // Sanitised here as well as in the action. The action's guard is the load-bearing one (the
  // hidden field is client-controlled and can be edited before submit); doing it here too just
  // keeps an attacker-supplied ?next= out of the rendered HTML.
  const next = safeNext((await searchParams).next);
  return (
    <main className="flex min-h-screen items-center justify-center">
      <div className="flex flex-col items-center gap-6">
        <h1 className="text-xl font-semibold">Sign in to OpsyBots</h1>
        <LoginForm next={next} />
      </div>
    </main>
  );
}
