// SPDX-License-Identifier: Apache-2.0
/**
 * Turns a CloudFormation name or ARN expression into a concrete string for display.
 *
 * The one rule that matters: an expression this cannot fully resolve is returned UNRESOLVED, not
 * partially substituted and not guessed. This text is read by people auditing what a vendor can
 * reach in their account, and a plausible-looking wrong ARN is worse than a visible placeholder.
 */

export interface ResolveVars {
  resourcePrefix: string;
  region: string;
  accountId: string;
}

export type Resolved =
  | { kind: "resolved"; value: string }
  | { kind: "unresolved"; expression: string };

/**
 * The GetAtt values we can derive from the account's own identity, and only those.
 *
 * FindingsKey.Arn is deliberately absent: a KMS key ARN ends in a generated key id that exists
 * only in the customer's account. The alias is what we can name truthfully.
 *
 * Built with a null prototype (Object.create(null)) rather than an object literal. A CloudFormation
 * logical id can be almost any alphanumeric string, so a placeholder like ${constructor} or
 * ${toString} must miss this table, not resolve to an inherited Object.prototype member. Combined
 * with the Object.hasOwn guard in resolveExpression below, neither the table's own shape nor a
 * future rewrite of it as a plain literal can reopen that hole.
 */
export function buildGetAttTable(vars: ResolveVars): Record<string, string> {
  const table: Record<string, string> = Object.create(null);
  table["FindingsBucket.Arn"] = `arn:aws:s3:::${vars.resourcePrefix}-agent-findings`;
  return table;
}

const PLACEHOLDER = /\$\{([^}]+)\}/g;

export function resolveExpression(expr: string, vars: ResolveVars): Resolved {
  const getAtt = buildGetAttTable(vars);
  let unresolved = false;

  const value = expr.replace(PLACEHOLDER, (whole, name: string) => {
    if (name === "ResourcePrefix") return vars.resourcePrefix;
    if (name === "AWS::Region") return vars.region;
    if (name === "AWS::AccountId") return vars.accountId;
    // Object.hasOwn, not a bracket-lookup undefined check: a plain `getAtt[name] !== undefined`
    // walks the prototype chain, so a placeholder naming an inherited Object.prototype member
    // (constructor, toString, hasOwnProperty, __proto__) would resolve to that member instead of
    // missing. This guard holds even if buildGetAttTable is ever rewritten as a plain literal.
    if (Object.hasOwn(getAtt, name)) {
      const att = getAtt[name];
      if (att !== undefined) return att;
    }
    unresolved = true;
    return whole;
  });

  return unresolved ? { kind: "unresolved", expression: expr } : { kind: "resolved", value };
}
