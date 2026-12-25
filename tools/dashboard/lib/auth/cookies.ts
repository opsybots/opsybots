// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { cookies } from "next/headers";
import { deleteAppCookie, setAppCookie, type AppCookieOptions } from "@/lib/app-cookies";
import { ID_TOKEN_COOKIE, ACCESS_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE } from "./cookie-names";

export { ID_TOKEN_COOKIE, ACCESS_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE } from "./cookie-names";

/** Tokens persisted as cookies. `refreshToken` is absent on a refresh response. */
export interface AuthTokens {
  idToken: string;
  accessToken: string;
  refreshToken?: string;
}

/** Computed per call, not at module load, so a test can stub the environment. The helpers add the
 *  path. */
function authCookieOptions(): AppCookieOptions {
  return {
    httpOnly: true,
    // Secure whenever the app is served over HTTPS (prod + any HTTPS preview), not just NODE_ENV.
    secure: /^https:\/\//i.test(process.env.APP_BASE_URL ?? "") || process.env.NODE_ENV === "production",
    sameSite: "lax",
  };
}

export async function setAuthCookies(t: AuthTokens): Promise<void> {
  const store = await cookies();
  const options = authCookieOptions();
  setAppCookie(store, ID_TOKEN_COOKIE, t.idToken, options);
  setAppCookie(store, ACCESS_TOKEN_COOKIE, t.accessToken, options);
  if (t.refreshToken) {
    setAppCookie(store, REFRESH_TOKEN_COOKIE, t.refreshToken, { ...options, maxAge: 60 * 60 * 24 * 30 });
  }
}

export async function clearAuthCookies(): Promise<void> {
  const store = await cookies();
  // Delete with the same path the cookies were set with (appPath("/"), through the helper), else
  // the browser won't match/clear them when signout runs from a non-root path (/api/auth/signout).
  for (const c of [ID_TOKEN_COOKIE, ACCESS_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE]) {
    deleteAppCookie(store, c);
  }
}

export async function readAuthCookie(name: string): Promise<string | null> {
  const store = await cookies();
  return store.get(name)?.value ?? null;
}
