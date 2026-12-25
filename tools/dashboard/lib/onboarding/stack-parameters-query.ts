// SPDX-License-Identifier: Apache-2.0
/**
 * The half of a generated update command that keeps a stack's other settings. It reads the
 * parameter names from the stack itself, never from this dashboard's own template list, because
 * CloudFormation refuses UsePreviousValue for a parameter the stack does not have, and resolves a
 * parameter left out to its DEFAULT (for Regions, quietly changing what is scanned). A stack made
 * from an older template therefore gets exactly its own set, and a parameter a newer template adds
 * takes its default.
 *
 * Pure and client-safe: no AWS and no server-only import, so a client component may import it.
 */

/** JMESPath's JSON literal, inside backticks: no shell expands anything in a single-quoted query. */
const jsonLiteral = (s: string) => "`" + JSON.stringify(s) + "`";

/**
 * A `describe-stacks` query that prints every parameter of the stack EXCEPT `changed`, as
 * `ParameterKey=<name>,UsePreviousValue=true`. Under `--output text` the list comes out
 * tab-separated, which bash and zsh both split into one word per parameter. `changed` must not be
 * empty: `[?]` is no JMESPath filter, and a command that changes nothing has no reason to exist.
 */
export function keepOtherParametersQuery(changed: readonly string[]): string {
  if (changed.length === 0) throw new Error("keepOtherParametersQuery needs at least one changed parameter");
  return (
    "Stacks[0].Parameters[?" +
    changed.map((p) => `ParameterKey!=${jsonLiteral(p)}`).join(" && ") +
    "].join(" +
    jsonLiteral("") +
    ", [" +
    jsonLiteral("ParameterKey=") +
    ", ParameterKey, " +
    jsonLiteral(",UsePreviousValue=true") +
    "])"
  );
}

/** The command substitution that expands, in the customer's shell, to the stack's other
 *  parameters kept at their previous values. It runs in the same account, Region and shell as the
 *  update it sits in. */
export function keepOtherParametersSubshell(
  region: string,
  stackName: string,
  changed: readonly string[],
): string {
  return (
    `$(aws cloudformation describe-stacks --stack-name ${stackName} --region ${region} --output text ` +
    `--query '${keepOtherParametersQuery(changed)}')`
  );
}
