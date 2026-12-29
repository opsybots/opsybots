// SPDX-License-Identifier: Apache-2.0
import { shellSingleQuote } from "../onboarding/update-url";

/**
 * The dashboard stack's own update links and command (customer-edition check-in and updates spec
 * 4.7 steps 2 and 5, 4.8): where the stack is, which template the update loads, and the
 * `update-stack` command that applies it.
 *
 * Pure: no AWS SDK, no `server-only`, no `next/*`. The environment is injected into `ownStack`,
 * so a test (or a local run, where none of the three variables is set) needs nothing from the
 * machine. Nothing here can emit the text "null" or "undefined": a missing stack id yields the
 * stacks-list link, and a missing region yields `region: null` so the caller hides the link.
 */

/**
 * Every parameter on cloudformation/opsybots-dashboard.yaml, i.e. the template the stack runs
 * now. The generated update command names ALL of them with UsePreviousValue, because CloudFormation
 * resolves an OMITTED parameter to its DEFAULT, not to its previous value: a name missing here would
 * silently revert that setting (a custom domain, the report sender, the permissions boundary, a
 * mirrored artifact bucket) on the customer's next update. These are the running template's own
 * parameters, so the stack has every one; a parameter the NEW template adds takes its default.
 *
 * A shipped dashboard template parameter is therefore never removed while any supported update source
 * still names it: updates skip releases, and every older dashboard's command names every parameter it
 * shipped with, while CloudFormation refuses UsePreviousValue for a parameter the new template lacks,
 * so that customer's update would fail. dashboard-stack.test.ts reads the template and fails when this
 * list and its Parameters: block disagree (the same guard check-agents Check 15 gives the onboarding
 * template), and when the template lacks a name from its frozen list of every parameter ever shipped.
 *
 * There are two exceptions. v2.0.0 dropped LicenseKey. The release after v2.3.0 dropped the ten
 * Deploy<Agent> switches, because every agent is on and the dashboard pauses them, and AgentsTemplateUrl
 * and AgentsArtifactVersion, which only tested releases. An update from an older version goes through the
 * console, or takes those names out of the command. The rule stands from that release on.
 */
export const DASHBOARD_STACK_PARAM_NAMES = [
  "OrganizationName",
  "AdminEmail",
  "DomainName",
  "CertificateArn",
  "HostedZoneId",
  "DisableExecuteApiEndpoint",
  "ReportSenderEmail",
  "AlarmEmail",
  "EnableWaf",
  "EnableAgentAccess",
  "CheckForUpdates",
  "ScanThisAccount",
  "ScanRegions",
  "OrgContext",
  "ResourcePrefix",
  "ArtifactBucket",
  "PermissionsBoundaryArn",
  "AdditionalSigningProfileArns",
  "AgentsResourcePrefix",
  "AgentsExternalId",
] as const;

/**
 * What CloudFormation's form calls the settings this dashboard points people at: the template's
 * ParameterLabels, which the console shows in place of the parameters' own names. Text that sends someone
 * to a setting takes its name from here, and dashboard-stack.test.ts holds these to the template.
 */
export const DASHBOARD_SETTING_LABELS = {
  AdminEmail: "Admin email",
  ReportSenderEmail: "Report sender email",
  EnableAgentAccess: "Agent access",
  CheckForUpdates: "Check for updates",
  PermissionsBoundaryArn: "Permissions boundary ARN",
  AgentsResourcePrefix: "Agents' resource prefix",
} as const satisfies Partial<Record<(typeof DASHBOARD_STACK_PARAM_NAMES)[number], string>>;

export interface OwnStack {
  /** The full stack ARN the web function was given (`OPSYBOTS_STACK_ID`), or null when unset
   *  (local development, or an install that predates the variable). */
  stackId: string | null;
  /** The Lambda's region (`AWS_REGION`), or null when unset. Callers hide the link on null. */
  region: string | null;
  /** The bucket the stack loads its code from: the customer's own (`OPSYBOTS_ARTIFACT_BUCKET`), or
   *  `opsybots-artifacts-<region>`. The empty string when there is neither a bucket nor a region
   *  to name the default one by; `region === null` is the caller's cue to hide the link. */
  bucket: string;
  /** True when the customer mirrors the artifacts into a bucket of their own. */
  ownBucket: boolean;
}

/** An unset or whitespace-only variable is absent, so a blank parameter value never counts. */
function present(value: string | undefined): string | null {
  const trimmed = value?.trim() ?? "";
  return trimmed === "" ? null : trimmed;
}

/** Where this dashboard's own stack lives, read from the three variables the dashboard template
 *  hands the web function (spec 4.8). Locally none is set and everything is null or empty. */
export function ownStack(env: Record<string, string | undefined> = process.env): OwnStack {
  const stackId = present(env.OPSYBOTS_STACK_ID);
  const region = present(env.AWS_REGION);
  const mirror = present(env.OPSYBOTS_ARTIFACT_BUCKET);
  return {
    stackId,
    region,
    bucket: mirror ?? (region === null ? "" : `opsybots-artifacts-${region}`),
    ownBucket: mirror !== null,
  };
}

/** The public https URL of the dashboard template for a version, in `bucket` (the stack's own, from
 *  `ownStack`) and `region`. The agents template's equivalent is `templateUrlFor`. */
export function dashboardTemplateUrl(region: string, bucket: string, version: string): string {
  return `https://${bucket}.s3.${region}.amazonaws.com/cloudformation/${version}/opsybots-dashboard.yaml`;
}

/** The CloudFormation console page for the dashboard's own stack. With its id and a template, the
 *  update itself: the wizard's first page with Replace existing template chosen and the template's
 *  address filled in (checked in the live console on 2026-10-20; CloudFormation documents a pre-filled
 *  link only for creating a stack, so a console change could stop it, and this is the one place to
 *  change). With its id alone, the stack (one click from Update stack). The stacks list otherwise (a
 *  local run, or an install that predates `OPSYBOTS_STACK_ID`). Whether a link is the pre-filled one
 *  is `dashboardLinkPrefilled`, which the steps read so they never say to paste what is filled in. */
export function dashboardStackConsoleUrl(region: string, stackId: string | null, templateUrl: string | null = null): string {
  const base = `https://${region}.console.aws.amazon.com/cloudformation/home?region=${region}`;
  if (stackId === null) return `${base}#/stacks`;
  const stack = `stackId=${encodeURIComponent(stackId)}`;
  return templateUrl === null
    ? `${base}#/stacks/stackinfo?${stack}`
    : `${base}#/stacks/update/template?${stack}&templateURL=${encodeURIComponent(templateUrl)}`;
}

/** The console's events page for one stack, nested ones included: where a failed update's cause is read. */
export function stackEventsUrl(region: string, stackId: string): string {
  return `https://${region}.console.aws.amazon.com/cloudformation/home?region=${region}#/stacks/events?stackId=${encodeURIComponent(stackId)}`;
}

/** Whether `dashboardStackConsoleUrl` gives the pre-filled update for these inputs. */
export function dashboardLinkPrefilled(stackId: string | null, templateUrl: string | null): boolean {
  return stackId !== null && templateUrl !== null;
}

/** Characters that mean nothing to a POSIX shell. A stack ARN (':' and '/'), a region, a bucket and
 *  a template URL without a query string are all inside this set, so the usual command has no quotes
 *  to read around or copy by mistake. */
const SHELL_SAFE = /^[A-Za-z0-9_@%+=:,./-]+$/;

/** `value` as one shell word: itself when it is all safe characters, single-quoted otherwise. */
function shellArg(value: string): string {
  return SHELL_SAFE.test(value) ? value : shellSingleQuote(value);
}

/** The customer-executed update: one `update-stack` against the new template URL, naming every
 *  parameter of the running template with UsePreviousValue (see DASHBOARD_STACK_PARAM_NAMES), and
 *  both capabilities the console asks for on this stack: the IAM one, and AUTO_EXPAND for the nested
 *  stack that holds this account's agents.
 *  `stack` is what `--stack-name` gets: the loader passes the stack's ARN (`ownStack().stackId`),
 *  which update-stack accepts as readily as a name and which cannot match another stack, or the
 *  default name `opsybots-dashboard` when the id is unknown (the caller's call; a null never reaches
 *  this function). Either is quoted for the shell only when it needs to be. */
export function dashboardUpdateCli(region: string, stack: string, templateUrl: string): string {
  const params = DASHBOARD_STACK_PARAM_NAMES.map((n) => `ParameterKey=${n},UsePreviousValue=true`).join(" ");
  return (
    `aws cloudformation update-stack --stack-name ${shellArg(stack)} --region ${shellArg(region)} ` +
    `--template-url ${shellArg(templateUrl)} ` +
    `--parameters ${params} ` +
    `--capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND`
  );
}
