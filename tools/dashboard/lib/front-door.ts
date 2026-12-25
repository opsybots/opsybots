// SPDX-License-Identifier: Apache-2.0
/**
 * The dashboard's base path and the one header its front door writes (customer-edition C spec 4.1).
 *
 * The dashboard is served behind a regional API Gateway REST API on stage "app", on the bare
 * execute-api address and behind a customer domain mapped at /app alike, so it is built with
 * basePath "/app" (next.config.ts) and every path the app writes by hand carries it. There is one
 * front door and one base path, so nothing here reads a variable.
 *
 * Imports nothing, on purpose, and a test pins it: the converter, next.config.ts and client
 * components all import this file. The opennext/ converter and wrapper (OpenNext's own esbuild
 * compiles them, not Next) take only the two constants CLIENT_IP_HEADER and API_GATEWAY_BASE_PATH
 * from here, never basePath() or appPath(); opennext/boundary.test.ts pins that.
 */

/** The header the API Gateway converter writes the client's TCP source IP into (spec 4.3, 4.5). */
export const CLIENT_IP_HEADER = "x-opsybots-client-ip";

/** The build's basePath. Its API Gateway stage is named "app" to match (spec 4.1). */
export const API_GATEWAY_BASE_PATH = "/app";

/** The base path every path the app writes by hand starts with: "/app". */
export function basePath(): string {
  return API_GATEWAY_BASE_PATH;
}

/**
 * A root-relative path with the basePath in front, for every place the app emits a path by hand
 * rather than through Next's own helpers (spec 4.6). appPath("/") is the basePath alone ("/app",
 * never "/app/"), matching what Next renders for <Link href="/">. A path starting with "//" or "/\"
 * is refused: it is a network-path reference that a browser resolves to another host (and treats "\"
 * as "/" in an http(s) URL), so putting the basePath in front of it would not make it safe. URL
 * parsing removes tab, LF and CR from its input before it reads the path, so the check runs on the
 * path with those three removed (a slash, a tab, then another slash is refused too). The path is
 * refused as given, never cleaned.
 */
export function appPath(path: string): string {
  if (!path.startsWith("/")) {
    throw new Error(`appPath needs a path starting with "/", got "${path}"`);
  }
  if (/^\/[\/\\]/.test(path.replace(/[\t\n\r]/g, ""))) {
    throw new Error(`appPath needs a root-relative path, not "${path}"`);
  }
  if (path === "/") return API_GATEWAY_BASE_PATH;
  return API_GATEWAY_BASE_PATH + path;
}
