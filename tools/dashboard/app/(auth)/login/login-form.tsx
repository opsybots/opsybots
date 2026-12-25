// SPDX-License-Identifier: Apache-2.0
"use client";

import { useActionState } from "react";
import { signInAction, completeNewPasswordAction, submitMfaAction } from "./actions";
import type { SignInResult } from "@/lib/auth/cognito";

export function LoginForm({ next }: { next: string }) {
  async function dispatch(prev: SignInResult | null, fd: FormData): Promise<SignInResult> {
    const stage = (fd.get("__stage") as string) ?? "credentials";
    if (stage === "new_password_required") return completeNewPasswordAction(prev, fd);
    if (stage === "mfa") return submitMfaAction(prev, fd);
    return signInAction(prev, fd);
  }

  const [result, action, pending] = useActionState<SignInResult | null, FormData>(dispatch, null);

  const stage = result?.status ?? "credentials";
  const username = result && "username" in result ? result.username : "";
  const session = result && "session" in result ? result.session : "";

  // No success branch here on purpose: a successful action redirects server-side, so this
  // component never renders a "signed in" state. It used to return {status:"ok"} and let a
  // useEffect call a second action just to navigate, which rendered an empty form (no stage
  // matched "ok") for the length of that extra round-trip.
  return (
    <form action={action} className="flex w-80 flex-col gap-3">
      <input type="hidden" name="__stage" value={stage} />
      <input type="hidden" name="username" value={username} />
      <input type="hidden" name="session" value={session} />
      <input type="hidden" name="next" value={next} />

      {stage === "credentials" || stage === "error" ? (
        <>
          <label className="text-sm">
            Email
            <input name="email" type="email" required className="mt-1 w-full rounded-sm border px-2 py-1" />
          </label>
          <label className="text-sm">
            Password
            <input name="password" type="password" required className="mt-1 w-full rounded-sm border px-2 py-1" />
          </label>
        </>
      ) : null}

      {stage === "new_password_required" ? (
        <label className="text-sm">
          Set a new password
          <input name="newPassword" type="password" required className="mt-1 w-full rounded-sm border px-2 py-1" />
        </label>
      ) : null}

      {stage === "mfa" ? (
        <label className="text-sm">
          Authenticator code
          <input name="code" inputMode="numeric" required className="mt-1 w-full rounded-sm border px-2 py-1" />
        </label>
      ) : null}

      {result?.status === "error" ? <p className="text-sm text-red-600">{result.message}</p> : null}

      <button
        type="submit"
        disabled={pending}
        className="rounded-sm bg-accent px-3 py-2 font-medium text-accent-fg hover:bg-accent/90 disabled:opacity-50"
      >
        {pending ? "…" : "Continue"}
      </button>
    </form>
  );
}
