// SPDX-License-Identifier: Apache-2.0
/**
 * Why Bedrock refused, and what the customer can do about it.
 *
 * Bedrock returns `AccessDeniedException` for an account Anthropic models are not set up for, for
 * a missing IAM permission, and for a service control policy that denies Bedrock, and the only
 * thing separating them is the message text. That is a heuristic on a string AWS owns and may
 * reword, so an unrecognised denial classifies as `unknown_denial` and the remediation names every
 * cause. Guessing one and being wrong sends a customer to fix the wrong thing and wastes the
 * trust this message exists to earn.
 *
 * There is no per-Region grant to send anyone to. Since October 2025 Bedrock enables its
 * serverless models by default and AWS removed the console's "Model access" page; Anthropic
 * models still need a one-time use-case form per account, and the first call in an account
 * completes an AWS Marketplace subscription that only a principal with aws-marketplace
 * permissions can make. The roles we assume have none, so the fix is an administrator's prompt
 * in the playground, not anything our probe or the agents can do.
 *
 * Deliberately NOT `server-only`: it is pure, and the remediation text is rendered by client
 * components (the connect wizard, the account badge).
 */
export type BedrockAccessCause =
  | "model_access_not_granted"
  | "iam_denied"
  | "account_verification_pending"
  | "unknown_denial"
  | "ok";

const DENIAL_NAMES = new Set(["AccessDeniedException", "AccessDenied"]);

export function classifyBedrockError(err: unknown): BedrockAccessCause {
  if (!err || typeof err !== "object") return "ok";
  const name = "name" in err ? String((err as { name: unknown }).name) : "";
  if (!DENIAL_NAMES.has(name)) return "ok";
  const message = "message" in err ? String((err as { message: unknown }).message) : "";
  // FIRST, deliberately. An account's first Bedrock call in a Region trips AWS's verification
  // gate, and it answers AccessDeniedException like everything else here. Its remedy is the
  // opposite of the others (change nothing, wait), so if AWS ever adds the words "model access"
  // to this message, the verification rule must still win.
  if (/account is currently being verified|until your account is verified/i.test(message)) {
    return "account_verification_pending";
  }
  // Before the IAM rule, deliberately: AWS's Marketplace refusal ("Model access is denied due to
  // IAM user or service role is not authorized to perform the required AWS Marketplace
  // actions") also contains "is not authorized to perform", and its fix is an administrator's
  // first prompt, not a stack update.
  if (/access to the model|model access|not authorized to invoke this model/i.test(message)) {
    return "model_access_not_granted";
  }
  if (/is not authorized to perform|no identity-based policy/i.test(message)) return "iam_denied";
  return "unknown_denial";
}

export interface Remediation {
  title: string;
  body: string;
  consoleUrl: string | null;
}

/** The first-use steps, said once so every cause that may need them says them the same way. */
const FIRST_USE_STEPS =
  `an administrator must choose Claude Sonnet 4.6 in the Bedrock console's Model catalog, open ` +
  `it in the playground, submit Anthropic's one-time use-case form if it asks, and send one ` +
  `prompt`;

export function remediationFor(cause: BedrockAccessCause, region: string): Remediation {
  // The console's home, not a deep link: AWS removed the "Model access" page this used to open,
  // and the catalog and playground are a click from here. The Region is the account's own, where
  // its agents call Bedrock from.
  const bedrockConsoleUrl = `https://${region}.console.aws.amazon.com/bedrock/home?region=${region}`;
  switch (cause) {
    case "ok":
      return { title: "", body: "", consoleUrl: null };
    case "model_access_not_granted":
      return {
        title: "Claude is not set up for this AWS account yet",
        body:
          `Bedrock turns its models on by default, but Anthropic models need a one-time setup in ` +
          `each AWS account, and the roles this dashboard and its agents use cannot do it: ` +
          `${FIRST_USE_STEPS}, then recheck. That prompt also completes the account's AWS ` +
          `Marketplace subscription for the model, which can take up to 15 minutes; if AWS is still ` +
          `processing the form, it emails you when that finishes. Until then your findings are ` +
          `written without model review, and your weekly brief falls back to this dashboard's own ` +
          `Bedrock access in ${region}, which needs the same setup in the AWS account this ` +
          `dashboard runs in.`,
        consoleUrl: bedrockConsoleUrl,
      };
    case "iam_denied":
      return {
        title: "Bedrock says the dashboard's role in this account is not authorized",
        body:
          `The call to bedrock:InvokeModel was refused by a permissions policy. Either your ` +
          `CloudFormation stack predates that permission, so update it to the current version, ` +
          `or a service control policy or permissions boundary denies Bedrock in ${region} or in ` +
          `a Region its inference profile routes to. Recheck after either fix.`,
        consoleUrl: null,
      };
    case "account_verification_pending":
      return {
        title: "AWS is still verifying this account for Bedrock",
        body:
          `This is normal on an account's first Bedrock call in a Region, and it is not ` +
          `something you have configured wrongly. AWS says verification usually takes under two ` +
          `hours; nothing needs changing, and scans in the meantime are written without model ` +
          `review. Recheck later, and contact AWS if it persists beyond that.`,
        consoleUrl: null,
      };
    case "unknown_denial":
      return {
        title: "Bedrock refused the call",
        body:
          `We could not tell why, so check these in order. If this AWS account has not used ` +
          `Claude on Bedrock before, ${FIRST_USE_STEPS}. If it has, your CloudFormation stack ` +
          `may predate the Bedrock permission and need updating, or a service control policy may ` +
          `deny Bedrock in ${region} or in a Region its inference profile routes to.`,
        consoleUrl: bedrockConsoleUrl,
      };
  }
}
