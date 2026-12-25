// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { boundaryCopy } from "./boundary-copy";

describe("boundaryCopy", () => {
  it("explains an AWS access failure as something the customer can act on", () => {
    const c = boundaryCopy({ name: "AwsAccessError", message: "not authorized" });
    expect(c.title).toBe("We could not reach your AWS account");
    expect(c.hint).toContain("still connected");
  });

  /**
   * Same rule as ErrorBanner: the control-plane KMS key is ours, so a platform-origin failure
   * must not send the customer off to audit their own IAM.
   */
  it("does not blame the customer's account for a platform-origin failure", () => {
    const c = boundaryCopy({ name: "AwsAccessError", origin: "platform" });
    expect(`${c.title} ${c.body} ${c.hint ?? ""}`).not.toContain("still connected");
    expect(`${c.title} ${c.body} ${c.hint ?? ""}`).not.toContain("trust policy");
    expect(c.body).toContain("The dashboard hit an error");
    expect(c.body).not.toContain("on our side");
    expect(c.body).toContain("not affected");
    expect(c.hint).toContain("Try again");
  });

  it("keeps the customer-origin copy for an unmarked AWS access failure", () => {
    expect(boundaryCopy({ name: "AwsAccessError" }).hint).toContain("still connected");
    expect(boundaryCopy({ name: "AwsAccessError", origin: "customer" }).hint).toContain(
      "still connected",
    );
  });

  /**
   * Next redacts a server error's name and message in production, so the generic branch is what
   * customers actually hit. It must stand on its own without quoting anything.
   */
  it("gives the generic branch no error text to lean on", () => {
    const c = boundaryCopy({ name: "Error", message: "TypeError: x of undefined" });
    expect(c.title).toBe("Something went wrong");
    expect(c.body).not.toContain("TypeError");
    expect(c.body).not.toContain("undefined");
  });

  it("handles a redacted error with no name or message at all", () => {
    const c = boundaryCopy({});
    expect(c.title).toBe("Something went wrong");
    expect(c.body.length).toBeGreaterThan(0);
  });

  /** An ARN in a dev-mode message must never reach the rendered copy. */
  it("never echoes the raw message for any branch", () => {
    const arn = "arn:aws:iam::111122223333:user/dev";
    for (const name of ["AwsAccessError", "Error", "NoAccessError"]) {
      const c = boundaryCopy({ name, message: `User: ${arn} is not authorized` });
      expect(`${c.title} ${c.body} ${c.hint ?? ""}`).not.toContain(arn);
    }
  });
});
