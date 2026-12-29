// SPDX-License-Identifier: Apache-2.0
import { DEPLOY_PARAMS_DATA } from "../agents.generated";
import { templateUrlFor } from "./launch-url";
import { keepOtherParametersSubshell } from "./stack-parameters-query";

/** The Deploy<Agent> CFN params, derived from agents.manifest.json (the single source of truth).
 *  Adding an agent to the manifest + `make sync-agents` wires it here automatically. */
export const DEPLOY_PARAMS = DEPLOY_PARAMS_DATA;

/** The `Deploy<Agent>` CFN params — the subset of STACK_PARAM_NAMES an OnboardingAgent maps to. */
export type DeployParamName = (typeof DEPLOY_PARAMS)[number];

/** Every parameter on cloudformation/opsybots-onboarding.yaml. Order matters only for stable output.
 *  An upgrade changes ArtifactVersion; a disconnect changes the Deploy* params; the rest UsePreviousValue.
 *  The Deploy* params derive from the manifest; the surrounding ones are fixed stack params. */
export const STACK_PARAM_NAMES = [
  "DashboardPrincipalArn",
  "ExternalId",
  "Regions",
  ...DEPLOY_PARAMS,
  "ResourcePrefix",
  "ArtifactVersion",
  "OrgContext",
  "ArtifactBucket",
  "PermissionsBoundaryArn",
  "AdditionalSigningProfileArns",
  // Every parameter the template declares must be named here. CloudFormation resolves an
  // OMITTED parameter to its DEFAULT, not to its previous value, and the reconfigure and
  // disconnect CLIs below pass an explicit --parameters list built from this constant, so a
  // missing entry silently reverts that setting on the customer's next reconfigure or disconnect.
  // The upgrade CLI reads the names from the stack itself instead (./stack-parameters-query.ts).
  // check_agents Check 15 asserts this list and the template's Parameters: block agree.
] as const;

export type StackParamName = (typeof STACK_PARAM_NAMES)[number];

/** The parameters the reconfigure and disconnect commands name: every one, so the three advanced
 *  parameters (ArtifactBucket, PermissionsBoundaryArn and AdditionalSigningProfileArns) keep their
 *  previous values (UsePreviousValue). Omitting ArtifactBucket would reset a mirrored stack onto
 *  OpsyBots' buckets, which a mirrored stack must not depend on (customer-edition install package
 *  spec 4.12 item 4). Both keep the stack's template (`--use-previous-template`), so they fit any
 *  stack on this release's template. A stack on an older one may lack a parameter named here (an
 *  agent added since, or one of the three, for a stack connected through "Connect agents already
 *  deployed"), and CloudFormation then refuses the command, because it rejects UsePreviousValue for
 *  a parameter the current stack does not have (it fails safe); the upgrade, which reads the stack's
 *  own names, brings it to a current template first.
 */
export function cliStackParamNames(): readonly StackParamName[] {
  return STACK_PARAM_NAMES;
}

/** Deep-link to the CloudFormation console stacks list filtered to this stack — one click from Update.
 *  (Mirrors teardown-url's buildTeardownConsoleUrl; the console *update* route needs the stackId,
 *  which the dashboard does not store, so we land on the stack and let the customer click Update.) */
export function buildUpdateConsoleUrl(region: string, stackName: string): string {
  return (
    `https://${region}.console.aws.amazon.com/cloudformation/home` +
    `?region=${region}#/stacks?filteringText=${encodeURIComponent(stackName)}`
  );
}

function renderParam(name: string, change: Record<string, string>): string {
  return name in change
    ? `ParameterKey=${name},ParameterValue=${change[name]}`
    : `ParameterKey=${name},UsePreviousValue=true`;
}

function updateStackCli(
  region: string,
  stackName: string,
  templateClause: string,
  change: Record<string, string>,
): string {
  const params = cliStackParamNames().map((n) => renderParam(n, change)).join(" ");
  return (
    `aws cloudformation update-stack --stack-name ${stackName} --region ${region} ` +
    `${templateClause} ` +
    `--parameters ${params} ` +
    `--capabilities CAPABILITY_NAMED_IAM`
  );
}

/** The one parameter an upgrade sets. */
const UPGRADE_CHANGED_PARAMS = ["ArtifactVersion"] as const;

/** Customer-executed upgrade: set ONLY ArtifactVersion, pointing at the latest template, and keep
 *  every other parameter the STACK has, read from the stack in the same command. A fixed list failed
 *  on every stack older than a parameter in it (an agent added since, above all), because
 *  CloudFormation refuses UsePreviousValue for a parameter the stack lacks; read from the stack, a
 *  parameter the new template adds takes its default instead, "yes" for a released agent. If the read prints
 *  nothing, CloudFormation refuses the update, since DashboardPrincipalArn and ExternalId have no
 *  default, so a failed read can never reset the stack's settings. */
export function buildUpgradeStackCli(region: string, stackName: string, latestVersion: string): string {
  return (
    `aws cloudformation update-stack --stack-name ${stackName} --region ${region} ` +
    `--template-url ${templateUrlFor(region, latestVersion)} ` +
    `--parameters ParameterKey=ArtifactVersion,ParameterValue=${latestVersion} ` +
    `${keepOtherParametersSubshell(region, stackName, UPGRADE_CHANGED_PARAMS)} ` +
    `--capabilities CAPABILITY_NAMED_IAM`
  );
}

/** Customer-executed disconnect-keep-data: set every Deploy* to "no", keep the deployed template
 *  + every other param. Removes the agent Lambdas/schedules; leaves the findings bucket + KMS key. */
export function buildDisconnectStackCli(region: string, stackName: string): string {
  const change = Object.fromEntries(DEPLOY_PARAMS.map((p) => [p, "no"]));
  return updateStackCli(region, stackName, "--use-previous-template", change);
}

/** The parameter changes a disconnect applies: every Deploy* flag set to "no".
 *  Shared by the disconnect CLI's intent and the dashboard's "what to change" display,
 *  so the human-readable list can never drift from the current agent set (was hardcoded to 4). */
export function disconnectChanges(): { param: string; value: string }[] {
  return DEPLOY_PARAMS.map((p) => ({ param: p, value: "no" }));
}

/** Single-quote a value for safe shell embedding (handles spaces, commas, quotes). */
export function shellSingleQuote(s: string): string {
  return `'${s.replaceAll("'", "'\\''")}'`;
}

/** Customer-executed reconfigure: change ONLY the given params (agents/regions/orgContext), keep the
 *  deployed template + every other param. Uses the JSON --parameters form (NOT the shorthand the
 *  upgrade/disconnect CLIs use) because Regions/OrgContext carry commas + spaces the shorthand can't. */
export function buildReconfigureStackCli(
  region: string,
  stackName: string,
  change: Partial<Record<StackParamName, string>>,
): string {
  const params = cliStackParamNames().map((n) =>
    n in change
      ? { ParameterKey: n, ParameterValue: change[n] as string }
      : { ParameterKey: n, UsePreviousValue: true },
  );
  return (
    `aws cloudformation update-stack --stack-name ${stackName} --region ${region} ` +
    `--use-previous-template ` +
    `--parameters ${shellSingleQuote(JSON.stringify(params))} ` +
    `--capabilities CAPABILITY_NAMED_IAM`
  );
}
