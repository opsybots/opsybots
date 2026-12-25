// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { keepOtherParametersQuery, keepOtherParametersSubshell } from "./stack-parameters-query";

describe("keepOtherParametersQuery", () => {
  it("lists every parameter but the changed ones, each kept at its previous value", () => {
    expect(keepOtherParametersQuery(["ArtifactVersion"])).toBe(
      'Stacks[0].Parameters[?ParameterKey!=`"ArtifactVersion"`]' +
        '.join(`""`, [`"ParameterKey="`, ParameterKey, `",UsePreviousValue=true"`])',
    );
  });

  it("excludes every changed parameter", () => {
    expect(keepOtherParametersQuery(["DashboardPrincipalArn", "ExternalId"])).toBe(
      'Stacks[0].Parameters[?ParameterKey!=`"DashboardPrincipalArn"` && ParameterKey!=`"ExternalId"`]' +
        '.join(`""`, [`"ParameterKey="`, ParameterKey, `",UsePreviousValue=true"`])',
    );
  });

  // `[?]` is not a JMESPath filter, and a command that changes nothing has no reason to exist.
  it("refuses an empty list", () => {
    expect(() => keepOtherParametersQuery([])).toThrow();
  });
});

describe("keepOtherParametersSubshell", () => {
  it("reads the stack's own parameters in the stack's region, as text, inside a single-quoted query", () => {
    expect(keepOtherParametersSubshell("eu-west-1", "opsybots-onboarding", ["ArtifactVersion"])).toBe(
      "$(aws cloudformation describe-stacks --stack-name opsybots-onboarding --region eu-west-1 --output text " +
        `--query '${keepOtherParametersQuery(["ArtifactVersion"])}')`,
    );
  });
});
