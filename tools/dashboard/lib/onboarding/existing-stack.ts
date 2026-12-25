// SPDX-License-Identifier: Apache-2.0
/**
 * Connecting agents that are already deployed (customer-edition cutover spec 4.2.1). An agents stack
 * created earlier, for this dashboard or another one, is pointed at this dashboard by changing exactly
 * two of its parameters, DashboardPrincipalArn and ExternalId. Nothing else in the stack changes, so
 * its findings bucket, history, suppressions and schedules stay where they are.
 *
 * Pure and client-safe: no AWS, no database, and nothing that imports a server-only module, so the
 * connect wizard may import from here. The server action builds the console link itself
 * (lib/onboarding/update-url.ts).
 */
import { z } from "zod";
import { SUPPORTED_HOME_REGIONS } from "./launch-url";
import { keepOtherParametersQuery, keepOtherParametersSubshell } from "./stack-parameters-query";
import { ConnectionName } from "@/lib/tenancy/connection-name";

const REGIONS = [...SUPPORTED_HOME_REGIONS] as [string, ...string[]];

/** The two parameters a connect changes. Every other parameter keeps its previous value. */
export const EXISTING_STACK_CHANGED_PARAMS = ["DashboardPrincipalArn", "ExternalId"] as const;
type ChangedParam = (typeof EXISTING_STACK_CHANGED_PARAMS)[number];

export const ExistingStackInput = z.object({
  accountId: z.string().regex(/^[0-9]{12}$/, "AWS account ID must be 12 digits"),
  label: ConnectionName,
  region: z.enum(REGIONS),
  // CloudFormation's own rule for a stack name. It also keeps the name safe unquoted in the command.
  stackName: z
    .string()
    .regex(
      /^[A-Za-z][A-Za-z0-9-]{0,127}$/,
      "A stack name starts with a letter and holds only letters, digits and hyphens",
    ),
  // Required, with no default: it must be the prefix the stack was created with, or the reader role
  // and findings bucket the connection check looks for do not exist.
  resourcePrefix: z
    .string()
    .regex(/^[a-z][a-z0-9-]{1,30}$/, "The prefix is lowercase, starts with a letter and is 2 to 31 characters"),
});
export type ExistingStackInput = z.infer<typeof ExistingStackInput>;

/** What a pending connection was created with, as the accounts repository returns it. */
export interface PendingConnection {
  resourcePrefix: string;
  region: string;
  stackName?: string | null;
}

/**
 * Why a submit cannot resume the account's pending connection, or null when it can. The connection
 * check looks for exactly the pending row's stack, prefix and Region, under its ExternalId, so a submit
 * naming any other value is refused rather than silently swapped.
 */
export function existingResumeMismatch(
  pending: PendingConnection,
  input: Pick<ExistingStackInput, "stackName" | "resourcePrefix" | "region">,
): string | null {
  const resume = (what: string, field: string, value: string) =>
    `This account already has a connection in progress, ${what}. Set the ${field} to "${value}" to resume it, or remove it on the Accounts page to start over.`;
  if (pending.stackName == null) {
    return "This account already has a connection in progress with no stack name on record. Remove it on the Accounts page, then connect again.";
  }
  if (pending.stackName !== input.stackName) {
    return resume(`for the stack "${pending.stackName}"`, "stack name", pending.stackName);
  }
  if (pending.resourcePrefix !== input.resourcePrefix) {
    return resume(`using the resource prefix "${pending.resourcePrefix}"`, "prefix", pending.resourcePrefix);
  }
  if (pending.region !== input.region) {
    return resume(`in the Region "${pending.region}"`, "Region", pending.region);
  }
  return null;
}

/**
 * Lists every parameter of the stack EXCEPT the two a connect changes, as
 * `ParameterKey=<name>,UsePreviousValue=true`, read from the stack itself (./stack-parameters-query.ts
 * says why). The upgrade command reads the same way.
 */
export const OTHER_PARAMETERS_QUERY = keepOtherParametersQuery(EXISTING_STACK_CHANGED_PARAMS);

export interface ExistingStackTarget {
  region: string;
  stackName: string;
  dashboardPrincipalArn: string;
  externalId: string;
}

/** Characters that can sit unquoted in the command: no comma (the shorthand's separator), no
 *  whitespace, no quote and nothing the shell expands. */
const SAFE_VALUE = /^[A-Za-z0-9:/_+=.@-]+$/;

/** The AWS CLI form of the update: run in the account that holds the stack. */
export function buildExistingStackCli(t: ExistingStackTarget): string {
  for (const [name, value] of Object.entries(t)) {
    if (!SAFE_VALUE.test(value)) throw new Error(`${name} cannot be carried in the update command: ${value}`);
  }
  const where = `--stack-name ${t.stackName} --region ${t.region}`;
  const others = keepOtherParametersSubshell(t.region, t.stackName, EXISTING_STACK_CHANGED_PARAMS);
  return (
    `aws cloudformation update-stack ${where} --use-previous-template --capabilities CAPABILITY_NAMED_IAM ` +
    `--parameters ParameterKey=DashboardPrincipalArn,ParameterValue=${t.dashboardPrincipalArn} ` +
    `ParameterKey=ExternalId,ParameterValue=${t.externalId} ${others}`
  );
}

/** Everything the wizard shows for one connect: the console route, the two values, the CLI. */
export interface ExistingStackInstructions {
  region: string;
  stackName: string;
  /** The prefix this connection was recorded with. The steps ask the admin to check it against the
   *  stack's own ResourcePrefix, because a wrong one leaves the check waiting for a role that does
   *  not exist. */
  resourcePrefix: string;
  consoleUrl: string;
  changes: { param: ChangedParam; value: string }[];
  cli: string;
}
