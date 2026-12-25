// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { normalizeHubPrincipalArn } from "./hub-principal";

describe("normalizeHubPrincipalArn", () => {
  it("converts an assumed-role session ARN to the underlying role ARN", () => {
    expect(
      normalizeHubPrincipalArn("arn:aws:sts::111122223333:assumed-role/opsybots-dashboard/i-123"),
    ).toBe("arn:aws:iam::111122223333:role/opsybots-dashboard");
  });

  it("passes a plain IAM role or user ARN through unchanged", () => {
    expect(normalizeHubPrincipalArn("arn:aws:iam::111122223333:role/hub")).toBe(
      "arn:aws:iam::111122223333:role/hub",
    );
    expect(normalizeHubPrincipalArn("arn:aws:iam::111122223333:user/ci")).toBe(
      "arn:aws:iam::111122223333:user/ci",
    );
  });

  it("returns null for unusable input", () => {
    expect(normalizeHubPrincipalArn(undefined)).toBeNull();
    expect(normalizeHubPrincipalArn("not-an-arn")).toBeNull();
  });
});
