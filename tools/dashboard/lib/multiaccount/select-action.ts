// SPDX-License-Identifier: Apache-2.0
"use server";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { revalidatePath } from "next/cache";
import { SELECTED_ACCOUNT_COOKIE } from "./cookie";
import { deleteAppCookie, setAppCookie } from "@/lib/app-cookies";
import { isAgentId } from "@/lib/agent-ids";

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

/** The page a form asks for. It names one of ours, never a path: a path would be an open redirect. */
function destination(formData: FormData): string {
  const agentId = formData.get("agentId");
  if (typeof agentId === "string" && isAgentId(agentId)) return `/agents/${agentId}`;
  return formData.get("open") === "findings" ? "/findings" : "/fleet";
}

/**
 * Scope the UI to `accountId`, then open one of its pages: Fleet, unless the form asks for
 * its findings or for one agent. All three show whichever account is selected.
 *
 * A form action rather than a client component: this needs no client JavaScript at all, and the
 * alternative (a link plus an onClick that awaits a server action) is the shape the account
 * switcher already needs `useTransition` for.
 *
 * The id is not validated here, and does not need to be: `resolveContext` looks the selected
 * account up with `getForTenant`, so a forged or stale cookie resolves to nothing and falls back
 * rather than granting access to an account the caller is not in.
 */
export async function openInAccount(formData: FormData): Promise<void> {
  const accountId = formData.get("accountId");
  if (typeof accountId === "string" && accountId !== "") await setSelectedAccount(accountId);
  revalidatePath("/", "layout"); // the top bar's account switcher shows the label
  // Outside any try/catch: redirect() signals by THROWING NEXT_REDIRECT.
  redirect(destination(formData));
}
