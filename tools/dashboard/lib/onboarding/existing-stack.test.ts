// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  ExistingStackInput,
  EXISTING_STACK_CHANGED_PARAMS,
  OTHER_PARAMETERS_QUERY,
  buildExistingStackCli,
  existingResumeMismatch,
} from "./existing-stack";

const TARGET = {
  region: "us-east-1",
  stackName: "opsybots-onboarding",
  dashboardPrincipalArn: "arn:aws:iam::111122223333:role/opsybots-dashboard",
  externalId: "0123456789abcdef0123456789abcdef",
};

const VALID = {
  accountId: "111122223333",
  label: "Production",
  region: "us-east-1",
  stackName: "acme-onboarding",
  resourcePrefix: "acme-scan",
};

describe("ExistingStackInput", () => {
  it("accepts a stack as it was created, under any name and prefix", () => {
    expect(ExistingStackInput.parse(VALID)).toEqual(VALID);
  });

  it("refuses a stack name CloudFormation would refuse", () => {
    for (const stackName of ["", "1stack", "my stack", "my_stack", "a".repeat(129)]) {
      const r = ExistingStackInput.safeParse({ ...VALID, stackName });
      expect(r.success, stackName).toBe(false);
    }
  });

  it("requires the prefix: it has no default, because it must be the stack's own", () => {
    const r = ExistingStackInput.safeParse({ ...VALID, resourcePrefix: "" });
    expect(r.success).toBe(false);
    // An empty string cannot tell a required key from one with a default, so the key is left out.
    const { resourcePrefix: _omit, ...rest } = VALID;
    expect(ExistingStackInput.safeParse(rest).success).toBe(false);
  });

  it("refuses a Region that is not a home region", () => {
    expect(ExistingStackInput.safeParse({ ...VALID, region: "sa-east-1" }).success).toBe(false);
  });
});

describe("the update command", () => {
  // Verified against a real agents stack with the AWS CLI (bash and zsh both split its output into
  // one word per parameter). It reads the stack's own parameter names, so a stack on an older or
  // newer template gets exactly its own set.
  it("reads every other parameter name from the stack itself", () => {
    expect(OTHER_PARAMETERS_QUERY).toBe(
      'Stacks[0].Parameters[?ParameterKey!=`"DashboardPrincipalArn"` && ParameterKey!=`"ExternalId"`]' +
        '.join(`""`, [`"ParameterKey="`, ParameterKey, `",UsePreviousValue=true"`])',
    );
  });

  it("sets the two parameters and keeps every other one through the stack's own list", () => {
    expect(buildExistingStackCli(TARGET)).toBe(
      "aws cloudformation update-stack --stack-name opsybots-onboarding --region us-east-1 " +
        "--use-previous-template --capabilities CAPABILITY_NAMED_IAM " +
        "--parameters ParameterKey=DashboardPrincipalArn,ParameterValue=arn:aws:iam::111122223333:role/opsybots-dashboard " +
        "ParameterKey=ExternalId,ParameterValue=0123456789abcdef0123456789abcdef " +
        "$(aws cloudformation describe-stacks --stack-name opsybots-onboarding --region us-east-1 --output text " +
        `--query '${OTHER_PARAMETERS_QUERY}')`,
    );
  });

  it("names no parameter of its own beyond the two it changes", () => {
    const cli = buildExistingStackCli(TARGET);
    const named = [...cli.matchAll(/ParameterKey=(\w+)/g)].map((m) => m[1]);
    expect(named).toEqual([...EXISTING_STACK_CHANGED_PARAMS]);
    for (const other of ["Regions", "ArtifactVersion", "ResourcePrefix", "OrgContext"]) {
      expect(cli).not.toContain(other);
    }
  });

  // The shorthand splits on commas and the shell on whitespace and quotes.
  it("refuses a value the command could not carry safely", () => {
    for (const bad of [
      { dashboardPrincipalArn: "arn:aws:iam::111122223333:role/a,b" },
      { dashboardPrincipalArn: "arn:aws:iam::111122223333:role/a b" },
      { externalId: "abc'def" },
      { externalId: "abc$(id)" },
    ]) {
      expect(() => buildExistingStackCli({ ...TARGET, ...bad }), JSON.stringify(bad)).toThrow();
    }
  });
});

describe("resuming a pending connection", () => {
  const pending = { resourcePrefix: "acme-scan", region: "us-east-1", stackName: "acme-onboarding" };

  it("resumes the same stack, prefix and Region", () => {
    expect(existingResumeMismatch(pending, VALID)).toBeNull();
  });

  // A pending row from the deploy wizard carries opsybots-onboarding.
  it("refuses a different stack name, naming the stored one and the Accounts page", () => {
    expect(existingResumeMismatch({ ...pending, stackName: "opsybots-onboarding" }, VALID)).toBe(
      'This account already has a connection in progress, for the stack "opsybots-onboarding". Set the stack name to "opsybots-onboarding" to resume it, or remove it on the Accounts page to start over.',
    );
  });

  it("refuses a pending connection with no stack name on record", () => {
    expect(existingResumeMismatch({ ...pending, stackName: null }, VALID)).toBe(
      "This account already has a connection in progress with no stack name on record. Remove it on the Accounts page, then connect again.",
    );
  });

  it("refuses a different prefix", () => {
    expect(existingResumeMismatch({ ...pending, resourcePrefix: "opsybots" }, VALID)).toBe(
      'This account already has a connection in progress, using the resource prefix "opsybots". Set the prefix to "opsybots" to resume it, or remove it on the Accounts page to start over.',
    );
  });

  it("refuses a different Region", () => {
    expect(existingResumeMismatch({ ...pending, region: "eu-west-1" }, VALID)).toBe(
      'This account already has a connection in progress, in the Region "eu-west-1". Set the Region to "eu-west-1" to resume it, or remove it on the Accounts page to start over.',
    );
  });
});
