// SPDX-License-Identifier: Apache-2.0
"use server";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { revalidatePath } from "next/cache";
import { SELECTED_ACCOUNT_COOKIE } from "./cookie";
import { deleteAppCookie, setAppCookie } from "@/lib/app-cookies";

/** Set (or clear, with null) the selected-account cookie. Called from the client switcher. */
export async function setSelectedAccount(accountId: string | null): Promise<void> {
  const store = await cookies();
  if (accountId) {
    setAppCookie(store, SELECTED_ACCOUNT_COOKIE, accountId, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
    });
  } else {
    deleteAppCookie(store, SELECTED_ACCOUNT_COOKIE);
  }
}

/**
 * Scope the UI to `accountId`, then open Fleet there.
 *
 * A form action rather than a client component: this needs no client JavaScript at all, and the
 * alternative (a link plus an onClick that awaits a server action) is the shape the account
 * switcher already needs `useTransition` for.
 *
 * The id is not validated here, and does not need to be: `resolveContext` looks the selected
 * account up with `getForTenant`, so a forged or stale cookie resolves to nothing and falls back
 * rather than granting access to an account the caller is not in.
 */
export async function openFleetForAccount(formData: FormData): Promise<void> {
  const accountId = formData.get("accountId");
  if (typeof accountId === "string" && accountId !== "") await setSelectedAccount(accountId);
  revalidatePath("/", "layout"); // the rail's account switcher shows the label
  // Outside any try/catch: redirect() signals by THROWING NEXT_REDIRECT.
  redirect("/fleet");
}
