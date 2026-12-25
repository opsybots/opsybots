// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { classifyBedrockError, remediationFor } from "./bedrock-access";

describe("classifyBedrockError", () => {
  it("recognises an ungranted model from the message AWS actually returns", () => {
    const err = Object.assign(new Error("You don't have access to the model with the specified model ID."), {
      name: "AccessDeniedException",
    });
    expect(classifyBedrockError(err)).toBe("model_access_not_granted");
  });

  it("recognises an IAM denial", () => {
    const err = Object.assign(
      new Error("User: arn:aws:sts::111122223333:assumed-role/opsybots-dashboard-reader/x is not authorized to perform: bedrock:InvokeModel"),
      { name: "AccessDeniedException" },
    );
    expect(classifyBedrockError(err)).toBe("iam_denied");
  });

  it("reads AWS's Marketplace refusal as the first-use setup, not as an IAM denial", () => {
    // The first call in an account completes an AWS Marketplace subscription, and a role without
    // aws-marketplace permissions (every role we assume) gets this. It contains "is not authorized
    // to perform" as well, but its fix is an administrator's first prompt, not a stack update.
    const err = Object.assign(
      new Error(
        "Model access is denied due to IAM user or service role is not authorized to perform the required AWS Marketplace actions.",
      ),
      { name: "AccessDeniedException" },
    );
    expect(classifyBedrockError(err)).toBe("model_access_not_granted");
  });

  it("falls back to unknown_denial rather than guessing when the message is unfamiliar", () => {
    // AWS may reword these at any time. Guessing wrong sends a customer to the wrong console page.
    const err = Object.assign(new Error("Access denied."), { name: "AccessDeniedException" });
    expect(classifyBedrockError(err)).toBe("unknown_denial");
  });

  it("does not classify a non-denial as a denial", () => {
    expect(classifyBedrockError(Object.assign(new Error("slow down"), { name: "ThrottlingException" }))).toBe("ok");
    expect(classifyBedrockError(new Error("socket hang up"))).toBe("ok");
    expect(classifyBedrockError(null)).toBe("ok");
  });
});

describe("remediationFor", () => {
  it("sends an account without Claude to the console in its own region, and says what to do there", () => {
    const r = remediationFor("model_access_not_granted", "eu-west-1");
    expect(r.consoleUrl).toBe("https://eu-west-1.console.aws.amazon.com/bedrock/home?region=eu-west-1");
    expect(r.body).toMatch(/use-case form/);
    expect(r.body).toMatch(/send one prompt/);
  });

  it("names every cause it cannot rule out when the cause is unknown", () => {
    const r = remediationFor("unknown_denial", "eu-west-1");
    expect(r.body).toMatch(/use-case form/);
    expect(r.body).toMatch(/stack/);
    expect(r.body).toMatch(/service control policy/);
  });

  it("does not blame the stack alone for an IAM denial an SCP can cause too", () => {
    const r = remediationFor("iam_denied", "eu-west-1");
    expect(r.body).toMatch(/stack/);
    expect(r.body).toMatch(/service control policy/);
  });

  it("never sends anyone to the per-Region Model access page AWS removed in October 2025", () => {
    // Serverless models are on by default and Anthropic's use-case form is once per account, so
    // there is no Region to "enable model access" in, and the old #/modelaccess link is dead.
    const causes = [
      "model_access_not_granted",
      "iam_denied",
      "account_verification_pending",
      "unknown_denial",
    ] as const;
    for (const cause of causes) {
      const r = remediationFor(cause, "eu-west-1");
      expect(r.consoleUrl ?? "").not.toMatch(/modelaccess/i);
      expect(`${r.title} ${r.body}`).not.toMatch(/model access|per Region/i);
    }
  });

  it("has nothing to say when there is nothing wrong", () => {
    expect(remediationFor("ok", "us-east-1").consoleUrl).toBeNull();
  });
});

describe("the account-verification gate", () => {
  // Verbatim from AWS, eu-central-1, 2026-08-30. The FIRST Bedrock call an account makes in a
  // new Region trips this, so every customer launching in a newly offered region meets it, and
  // it is the one denial whose correct remedy is to change nothing.
  const REAL_MESSAGE =
    "Your account is currently being verified. Verification normally takes less than 2 hours. " +
    "Until your account is verified, you may not have access to this operation. If you are still " +
    "receiving this message after more than 2 hours, please let us know by writing to " +
    "aws-verification@amazon.com. We appreciate your patience.";

  const err = () => Object.assign(new Error(REAL_MESSAGE), { name: "AccessDeniedException" });

  it("recognises it rather than falling through to unknown_denial", () => {
    expect(classifyBedrockError(err())).toBe("account_verification_pending");
  });

  it("tells the customer to wait, and NOT to go changing things that are already correct", () => {
    const r = remediationFor("account_verification_pending", "eu-central-1");
    expect(r.body).toMatch(/wait|hour/i);
    // The whole point: the two standing remedies are wrong here, and sending someone to fix a
    // thing that is not broken is what teaches them to distrust the message.
    expect(r.body).not.toMatch(/update the CloudFormation stack/i);
    expect(r.consoleUrl).toBeNull();
  });

  it("is checked before the other message rules, so a reworded gate cannot be misread", () => {
    // Defensive: if AWS ever adds "model access" to this message, the verification rule must
    // still win, because its remedy is the opposite of the model-access one.
    const reworded = Object.assign(
      new Error("Your account is currently being verified. You may not have model access yet."),
      { name: "AccessDeniedException" },
    );
    expect(classifyBedrockError(reworded)).toBe("account_verification_pending");
  });
});

describe("unknown_denial stays about the DURABLE causes", () => {
  it("does not offer 'just wait' to an account that has been degraded for weeks", () => {
    // Passive detection (lib/fleet/inference-health.ts) always reports unknown_denial, and it
    // fires on runs that fell back repeatedly. Verification clears in ~2 hours, so it is never
    // the explanation there; adding it here would tell a six-week-degraded customer to wait.
    const r = remediationFor("unknown_denial", "eu-west-1");
    expect(r.body).not.toMatch(/verif/i);
    expect(r.body).toMatch(/use-case form/);
    expect(r.body).toMatch(/stack/i);
  });
});

describe("remediationFor's account-access copy (install package spec 4.13, finding 6)", () => {
  it("never tells a customer install its brief is composed on OpsyBots' credentials", () => {
    const body = remediationFor("model_access_not_granted", "eu-west-1").body;
    expect(body).toBe(
      "Bedrock turns its models on by default, but Anthropic models need a one-time setup in each AWS account, and the roles this dashboard and its agents use cannot do it: an administrator must choose Claude Sonnet 4.6 in the Bedrock console's Model catalog, open it in the playground, submit Anthropic's one-time use-case form if it asks, and send one prompt, then recheck. That prompt also completes the account's AWS Marketplace subscription for the model, which can take up to 15 minutes; if AWS is still processing the form, it emails you when that finishes. Until then your findings are written without model review, and your weekly brief falls back to this dashboard's own Bedrock access in eu-west-1, which needs the same setup in the AWS account this dashboard runs in.",
    );
    expect(body).not.toMatch(/our credentials|United States/);
  });
});
