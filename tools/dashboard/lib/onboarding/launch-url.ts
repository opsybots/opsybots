// SPDX-License-Identifier: Apache-2.0
import { GENERATED_DEFAULT_ARTIFACT_VERSION, GENERATED_HOME_REGIONS } from "../agents.generated";

/** Home regions where the artifact + template buckets live (customers launch here).
 *  Generated from agents.manifest.json homeRegions by `make sync-agents`, for the same reason
 *  DEFAULT_ARTIFACT_VERSION is: a hand-kept copy drifts silently from the buckets that actually
 *  exist, and the failure mode is a customer picking a region whose template 404s. */
export const SUPPORTED_HOME_REGIONS = GENERATED_HOME_REGIONS;

/** Default pinned artifact version used for NEW onboardings. MUST match the CFN template's
 *  ArtifactVersion default; a release commit bumps both together (the release runbook). */
export const DEFAULT_ARTIFACT_VERSION = GENERATED_DEFAULT_ARTIFACT_VERSION;

/** The latest published artifact version the dashboard offers as an upgrade target.
 *  Equal to DEFAULT_ARTIFACT_VERSION (a version bump already requires a dashboard redeploy + publish),
 *  exposed under its own name so the upgrade-detection call site reads clearly. */
export const LATEST_ARTIFACT_VERSION = DEFAULT_ARTIFACT_VERSION;

/** The CloudFormation stack name the onboarding launch URL creates. Stored on the
 *  connected account so teardown can deep-link to the exact stack. */
export const ONBOARDING_STACK_NAME = "opsybots-onboarding";

/** The cross-account read role the onboarding stack creates. */
export function expectedRoleArn(accountId: string, resourcePrefix: string): string {
  return `arn:aws:iam::${accountId}:role/${resourcePrefix}-dashboard-reader`;
}

/** Public https URL of the onboarding template for a launch region + version. */
export function templateUrlFor(region: string, version: string): string {
  return `https://opsybots-artifacts-${region}.s3.${region}.amazonaws.com/cloudformation/${version}/opsybots-onboarding.yaml`;
}

export interface LaunchUrlParams {
  launchRegion: string;
  artifactVersion: string;
  dashboardPrincipalArn: string;
  externalId: string;
  scanRegions: string;
  resourcePrefix: string;
  orgContext: string;
  deploy: Record<string, "yes" | "no">;
}

/** Build a CloudFormation quick-create-link console URL with every parameter pre-filled. */
export function buildLaunchUrl(p: LaunchUrlParams): string {
  const base = `https://${p.launchRegion}.console.aws.amazon.com/cloudformation/home`;
  const params = new URLSearchParams();
  params.set("templateURL", templateUrlFor(p.launchRegion, p.artifactVersion));
  params.set("stackName", ONBOARDING_STACK_NAME);
  params.set("param_DashboardPrincipalArn", p.dashboardPrincipalArn);
  params.set("param_ExternalId", p.externalId);
  params.set("param_Regions", p.scanRegions);
  params.set("param_ResourcePrefix", p.resourcePrefix);
  params.set("param_ArtifactVersion", p.artifactVersion);
  params.set("param_OrgContext", p.orgContext);
  for (const [k, v] of Object.entries(p.deploy)) params.set(`param_${k}`, v);
  // The CloudFormation quick-create link is hash-routed at #/stacks/create/review
  // (NOT #/stacks/quickcreate, which the console rejects); params live AFTER the fragment.
  return `${base}?region=${p.launchRegion}#/stacks/create/review?${params.toString()}`;
}
