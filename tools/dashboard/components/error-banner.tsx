// SPDX-License-Identifier: Apache-2.0
import type { AwsAccessOrigin } from "@/lib/aws/errors";

/** The platform-origin sentence. The dashboard runs in the customer's own account, so it never says
 *  the problem is "on our side". */
const PLATFORM_BODY =
  "The dashboard hit an error reading this data. Your AWS accounts and findings are not affected.";

/**
 * Rendered when a page catches an AwsAccessError and can still show its chrome.
 *
 * `message` is accepted but deliberately NOT rendered: it is the raw SDK string, which carries a
 * full IAM ARN in development and is redacted to nothing useful in production. The prop stays in
 * the signature for stability, because a dozen pages pass the caught error's three fields through
 * verbatim. Nothing downstream reads it either: the client error report sends only the error name
 * and Next's digest (lib/observability/report-client-error.ts).
 *
 * `origin` decides whose problem this is, and it is required rather than defaulted so a new page
 * cannot silently misattribute one. A "platform" failure is the dashboard's own: the control-plane
 * KMS key is created by the install's stack and granted to the dashboard's own role, so when it
 * fails the connected AWS accounts are healthy and telling the customer to check their roles and
 * trust policies is both unactionable and untrue.
 *
 * The dashboard itself runs in the customer's own AWS account, so "on our side, not in your AWS
 * account" would be untrue, and the platform sentence says only what holds there (customer-edition
 * spec 4.8). The retry sentence under it points at support (/support names the address) and says
 * nothing about who runs the dashboard.
 */
export function ErrorBanner({
  resource,
  code,
  origin,
}: {
  resource: string;
  code: string;
  message: string;
  origin: AwsAccessOrigin;
}) {
  const platform = origin === "platform";
  return (
    <div className="rounded-xl border border-red-200 bg-red-50 p-4 text-sm dark:border-red-900 dark:bg-red-950">
      <h2 className="font-semibold text-red-800 dark:text-red-300">
        {platform ? (
          "OpsyBots could not finish loading this page"
        ) : (
          <>
            We could not read <code className="font-mono">{resource}</code>
          </>
        )}
      </h2>
      <p className="mt-1 max-w-prose text-red-700 dark:text-red-300">
        {platform
          ? PLATFORM_BODY
          : "OpsyBots could not read from this account just now. Your findings are unaffected."}
      </p>
      <p className="mt-2 max-w-prose text-red-700 dark:text-red-300">
        {platform
          ? "Try again in a moment. If it keeps happening, contact support with the code below."
          : "Check that the account is still connected and that its OpsyBots roles have not been removed or had their trust policy changed."}
      </p>
      <p className="mt-2 font-mono text-xs text-red-600 dark:text-red-400">{code}</p>
    </div>
  );
}
