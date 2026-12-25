// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { ErrorBanner } from "./error-banner";

function render(props: Parameters<typeof ErrorBanner>[0]): string {
  return renderToStaticMarkup(createElement(ErrorBanner, props));
}

describe("ErrorBanner", () => {
  it("names what could not be read", () => {
    const html = render({
      resource: "opsybots-agent-findings",
      code: "AccessDenied",
      message: "Access Denied",
      origin: "customer",
    });
    expect(html).toContain("opsybots-agent-findings");
  });

  /**
   * The old copy told the reader to check AWS_PROFILE and the default credential chain, which is
   * a developer's local setup. A customer has neither and cannot act on it.
   */
  it("does not tell a customer to check a local credential chain", () => {
    const html = render({ resource: "b", code: "AccessDenied", message: "Access Denied", origin: "customer" });
    expect(html).not.toContain("AWS_PROFILE");
    expect(html).not.toContain("credential chain");
  });

  it("says what the customer can actually check", () => {
    const html = render({ resource: "b", code: "AccessDenied", message: "Access Denied", origin: "customer" });
    expect(html).toContain("still connected");
  });

  /** The raw SDK message can carry an ARN in development. It stays out of the rendered banner. */
  it("does not render the raw AWS message", () => {
    const html = render({
      resource: "b",
      code: "AccessDenied",
      message: "User: arn:aws:iam::111122223333:user/dev is not authorized",
      origin: "customer",
    });
    expect(html).not.toContain("arn:aws:iam");
  });

  it("keeps the code visible for support", () => {
    const html = render({ resource: "b", code: "AccessDenied", message: "x", origin: "customer" });
    expect(html).toContain("AccessDenied");
  });
});

/**
 * The control-plane KMS key is the dashboard's own, not the connected account's (the dashboard
 * template grants the dashboard's own role kms:Encrypt/kms:Decrypt on it). When it
 * fails, the connected account is perfectly healthy, so the customer-origin copy is both
 * unactionable and untrue.
 */
describe("ErrorBanner platform origin", () => {
  const platform = {
    resource: "the control plane encryption key",
    code: "KMSInvalidStateException",
    message: "arn:aws:kms:us-east-1:111122223333:key/abc is disabled",
    origin: "platform",
  } as const;

  it("does not tell the customer to audit their own roles and trust policies", () => {
    const html = render(platform);
    expect(html).not.toContain("still connected");
    expect(html).not.toContain("trust policy");
    expect(html).not.toContain("OpsyBots roles");
  });

  // Customer-edition spec 4.8: the dashboard itself runs in the customer's own AWS account, so
  // "on our side, not in your AWS account" is untrue.
  it("says the dashboard hit an error and the findings are unaffected, without claiming it is on our side", () => {
    const html = render(platform);
    expect(html).toContain(
      "The dashboard hit an error reading this data. Your AWS accounts and findings are not affected.",
    );
    expect(html).not.toContain("on our side");
    expect(html).not.toContain("not in your AWS account");
  });

  it("keeps the heading, the retry sentence and the code, and still hides the raw message", () => {
    const html = render(platform);
    expect(html).toContain("OpsyBots could not finish loading this page");
    expect(html).toContain("contact support with the code below");
    expect(html).toContain("KMSInvalidStateException");
    expect(html).not.toContain("arn:aws:kms");
  });

  // The same props with a customer origin must render the customer-origin copy, and none of the
  // platform wording above.
  it("leaves the customer-origin copy alone", () => {
    const html = render({ ...platform, origin: "customer" });
    expect(html).toContain("still connected");
    expect(html).not.toContain("The dashboard hit an error");
    expect(html).not.toContain("contact support with the code below");
  });
});
