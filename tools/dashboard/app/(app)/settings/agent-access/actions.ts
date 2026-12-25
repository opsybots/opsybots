// SPDX-License-Identifier: Apache-2.0
"use server";

import { redirect } from "next/navigation";
import { globalSignOut } from "@/lib/auth/cognito";
import { clearAuthCookies, readAuthCookie } from "@/lib/auth/cookies";
import { ACCESS_TOKEN_COOKIE } from "@/lib/auth/cookie-names";

const NOT_DISCONNECTED = "Your agents were not disconnected. Sign out, sign back in, and try again.";

/**
 * Ends every sign-in the caller has, this browser's and their agents', then sends them to sign in.
 * It takes nothing from the browser and acts only on the caller's own access cookie.
 */
export async function disconnectAgents(): Promise<{ error: string }> {
  const accessToken = await readAuthCookie(ACCESS_TOKEN_COOKIE);
  if (!accessToken) return { error: NOT_DISCONNECTED };
  try {
    await globalSignOut(accessToken);
  } catch {
    return { error: NOT_DISCONNECTED };
  }
  await clearAuthCookies();
  // Outside the try: redirect() signals by throwing.
  redirect("/login");
}
