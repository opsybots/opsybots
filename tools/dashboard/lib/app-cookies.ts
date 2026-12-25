// SPDX-License-Identifier: Apache-2.0
import type { cookies } from "next/headers";
import { appPath } from "@/lib/front-door";

/**
 * Every server-side cookie write goes through these two (customer-edition C spec 4.6 E, decision
 * 12), which always pass `path: appPath("/")`, "/app", so another base path mapping on a customer's
 * domain never receives the Cognito tokens.
 *
 * Next defaults a cookie's path to "/" on set AND delete when none is given. A write that skips
 * these helpers sends the tokens to every other base path mapping on the customer's domain, and a
 * bare delete clears nothing at "/app", so sign-out would leave the tokens in place. A same-named
 * cookie at "/" also shadows one at "/app" wherever the API Gateway converter does not run (local
 * development: browsers send the longer path first and Next keeps the last duplicate), while behind
 * API Gateway the converter keeps the first. So lib/base-path-drift.test.ts fails on a direct .set(
 * or .delete( on a Next cookie store anywhere else.
 */

/** The cookie store `await cookies()` returns. */
export type CookieStore = Awaited<ReturnType<typeof cookies>>;

/** Everything a cookie write sets except its path, which these helpers own. */
export interface AppCookieOptions {
  httpOnly: boolean;
  secure: boolean;
  sameSite: "lax" | "strict";
  maxAge?: number;
}

export function setAppCookie(store: CookieStore, name: string, value: string, options: AppCookieOptions): void {
  store.set(name, value, { ...options, path: appPath("/") });
}

export function deleteAppCookie(store: CookieStore, name: string): void {
  store.delete({ name, path: appPath("/") });
}
