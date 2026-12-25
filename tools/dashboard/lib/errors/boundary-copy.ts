// SPDX-License-Identifier: Apache-2.0
import type { AwsAccessOrigin } from "@/lib/aws/errors";

/**
 * Error-boundary copy, kept pure so it can be tested without rendering a client component.
 *
 * Nothing here interpolates `error.message`. In development that message can carry a full IAM
 * ARN, and in production Next has already redacted it to nothing useful, so quoting it is a
 * liability in one environment and noise in the other.
 *
 * BOTH named branches are effectively unreachable in production. Next redacts a server error's
 * name along with its message before it reaches a client error boundary, so `error.name` there is
 * "Error" and the generic branch is what a customer actually gets; `origin` is a custom field and
 * does not survive that serialization either. What gives a customer good copy for an AWS failure
 * is the page-level catches, which hold the real typed error and render `ErrorBanner`. These
 * branches serve development, and the day Next carries more through. Do not read this module as
 * evidence that the boundary handles a KMS failure nicely in production.
 */
export interface BoundaryCopy {
  title: string;
  body: string;
  hint: string | null;
}

export function boundaryCopy(error: {
  name?: string;
  message?: string;
  origin?: AwsAccessOrigin;
}): BoundaryCopy {
  if (error.name === "AwsAccessError") {
    // The dashboard's own resource failed (its control-plane key, say), so the connected AWS
    // accounts are not the thing to go and check. See AwsAccessOrigin in lib/aws/errors.ts. The
    // dashboard runs in the customer's own AWS account, so the copy never says the problem is "on
    // our side"; it says what ErrorBanner's platform sentence says, in substance.
    if (error.origin === "platform") {
      return {
        title: "OpsyBots could not finish loading this page",
        body: "The dashboard hit an error loading this page. Your AWS accounts and findings are not affected.",
        hint: "Try again in a moment. If it keeps happening, contact support with the reference below.",
      };
    }
    return {
      title: "We could not reach your AWS account",
      body: "OpsyBots could not read from this account just now. Nothing has been lost, and your findings are unaffected.",
      hint: "Check that the account is still connected and that its OpsyBots roles have not been removed or had their trust policy changed.",
    };
  }

  if (error.name === "NoAccessError") {
    return {
      title: "No access",
      body: "Your account is not a member of any workspace yet.",
      hint: "Ask an administrator to grant you access.",
    };
  }

  return {
    title: "Something went wrong",
    body: "This page could not be loaded. The problem has been recorded.",
    hint: "Try again, and if it keeps happening send us the reference below.",
  };
}
