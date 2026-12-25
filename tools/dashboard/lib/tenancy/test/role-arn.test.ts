// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { roleArnFromCallerArn } from "./role-arn";

describe("roleArnFromCallerArn", () => {
  it("rebuilds the IAM role ARN from a GitHub Actions assumed-role session ARN", () => {
    expect(
      roleArnFromCallerArn(
        "arn:aws:sts::111122223333:assumed-role/opsybots-github-actions-dashboard-dsql-test/gha-dashboard-dsql-17823456789",
      ),
    ).toBe("arn:aws:iam::111122223333:role/opsybots-github-actions-dashboard-dsql-test");
  });

  it("keeps a non-default partition", () => {
    expect(roleArnFromCallerArn("arn:aws-us-gov:sts::123456789012:assumed-role/r/s")).toBe(
      "arn:aws-us-gov:iam::123456789012:role/r",
    );
  });

  it("refuses an IAM user, which AWS IAM GRANT cannot map", () => {
    expect(() => roleArnFromCallerArn("arn:aws:iam::111122223333:user/ci")).toThrow(
      /must run as an assumed IAM role/,
    );
  });

  it("refuses a value that could break out of the quoted ARN in AWS IAM GRANT", () => {
    expect(() =>
      roleArnFromCallerArn("arn:aws:sts::111122223333:assumed-role/r'; DROP TABLE x; --/s"),
    ).toThrow(/must run as an assumed IAM role/);
  });
});
