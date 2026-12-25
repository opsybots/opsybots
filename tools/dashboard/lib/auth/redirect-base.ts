// SPDX-License-Identifier: Apache-2.0
import { basePath } from "@/lib/front-door";

/**
 * The base a node route handler joins its redirect paths onto (customer-edition C spec 4.7,
 * decision 13): the request's own origin plus "/app". Join with appUrl(path, base), never
 * `new URL(path, base)`, which drops any path the base carries and so dropped the /app (spec 4.6 B).
 *
 * The converter sets Host from API Gateway's requestContext.domainName and drops X-Forwarded-Host,
 * so the origin is the host the browser used, and staying on it keeps a user on the bare address or
 * the custom domain, whichever they are on, instead of moving them between hosts mid-session.
 * APP_BASE_URL is not read here for the same reason.
 */
export function authRedirectBase(request: Pick<Request, "url">): string {
  return new URL(request.url).origin + basePath();
}
