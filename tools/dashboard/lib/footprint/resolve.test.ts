// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { resolveExpression, buildGetAttTable, type ResolveVars } from "./resolve";

const VARS: ResolveVars = {
  resourcePrefix: "acme",
  region: "eu-west-1",
  accountId: "123456789012",
};

describe("resolveExpression", () => {
  it("substitutes the resource prefix", () => {
    expect(resolveExpression("${ResourcePrefix}-cost-watchdog", VARS)).toEqual({
      kind: "resolved",
      value: "acme-cost-watchdog",
    });
  });

  it("substitutes region and account id", () => {
    expect(
      resolveExpression("arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:x", VARS),
    ).toEqual({ kind: "resolved", value: "arn:aws:lambda:eu-west-1:123456789012:function:x" });
  });

  it("substitutes a GetAtt it can derive", () => {
    expect(resolveExpression("${FindingsBucket.Arn}/*", VARS)).toEqual({
      kind: "resolved",
      value: "arn:aws:s3:::acme-agent-findings/*",
    });
  });

  it("leaves a GetAtt it cannot derive unresolved rather than guessing", () => {
    // The KMS key ARN contains a generated key id. Substituting a plausible ARN on an audit
    // page would be worse than showing the expression.
    expect(resolveExpression("${FindingsKey.Arn}", VARS)).toEqual({
      kind: "unresolved",
      expression: "${FindingsKey.Arn}",
    });
  });

  it("reports unresolved when only PART of the expression is underivable", () => {
    const out = resolveExpression("${ResourcePrefix}:${FindingsKey.Arn}", VARS);
    expect(out.kind).toBe("unresolved");
  });

  it("passes through an expression with no placeholders", () => {
    expect(resolveExpression("arn:aws:iam::aws:policy/service-role/X", VARS)).toEqual({
      kind: "resolved",
      value: "arn:aws:iam::aws:policy/service-role/X",
    });
  });

  it("resolves a wildcard region or account in a template ARN", () => {
    expect(resolveExpression("arn:aws:lambda:*:*:function:${ResourcePrefix}-*", VARS)).toEqual({
      kind: "resolved",
      value: "arn:aws:lambda:*:*:function:acme-*",
    });
  });

  // These four look like absurd inputs, but they are not test padding: they are the
  // prototype-chain class. A CloudFormation logical id is not restricted from colliding with an
  // Object.prototype member name, so a naive `getAttTable[name]` lookup resolves ${constructor},
  // ${__proto__}, ${toString} and ${hasOwnProperty} to inherited functions/values instead of
  // reporting them missing. The module's whole contract is that an unresolvable name is never
  // presented as resolved, and a stringified native function passed off as a real ARN on an
  // account owner's audit page is exactly the failure this module exists to prevent. Do not
  // delete these as noise.
  it.each(["constructor", "__proto__", "toString", "hasOwnProperty"])(
    "reports ${%s} as unresolved rather than resolving an inherited Object.prototype member",
    (name) => {
      expect(resolveExpression(`\${${name}}`, VARS)).toEqual({
        kind: "unresolved",
        expression: `\${${name}}`,
      });
    },
  );
});

describe("buildGetAttTable", () => {
  it("derives the findings bucket ARN and nothing it cannot know", () => {
    const t = buildGetAttTable(VARS);
    expect(t["FindingsBucket.Arn"]).toBe("arn:aws:s3:::acme-agent-findings");
    expect(t["FindingsKey.Arn"]).toBeUndefined();
  });

  // Same prototype-chain class as above, checked directly against the table this time: none of
  // these names should read back as present, own-derivable entries.
  it.each(["constructor", "__proto__", "toString", "hasOwnProperty"])(
    "reports no entry for %s",
    (name) => {
      const t = buildGetAttTable(VARS);
      expect(t[name]).toBeUndefined();
    },
  );
});
