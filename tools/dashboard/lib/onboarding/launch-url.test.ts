// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { GENERATED_DEFAULT_ARTIFACT_VERSION, GENERATED_HOME_REGIONS } from "../agents.generated";
import {
  SUPPORTED_HOME_REGIONS,
  DEFAULT_ARTIFACT_VERSION,
  ONBOARDING_STACK_NAME,
  expectedRoleArn,
  templateUrlFor,
  buildLaunchUrl,
} from "./launch-url";

describe("expectedRoleArn", () => {
  it("derives the dashboard-reader role ARN from account + prefix", () => {
    expect(expectedRoleArn("111122223333", "opsybots")).toBe(
      "arn:aws:iam::111122223333:role/opsybots-dashboard-reader",
    );
  });
});

describe("templateUrlFor", () => {
  it("points at the per-region public artifact bucket", () => {
    expect(templateUrlFor("us-west-2", "v0.3.0")).toBe(
      "https://opsybots-artifacts-us-west-2.s3.us-west-2.amazonaws.com/cloudformation/v0.3.0/opsybots-onboarding.yaml",
    );
  });
});

describe("buildLaunchUrl", () => {
  it("builds a quick-create-link URL with every param encoded", () => {
    const url = buildLaunchUrl({
      launchRegion: "us-east-1",
      artifactVersion: "v0.3.0",
      dashboardPrincipalArn: "arn:aws:iam::999:role/hub",
      externalId: "abc123",
      scanRegions: "us-east-1,us-west-2",
      resourcePrefix: "opsybots",
      orgContext: "a HIPAA org",
      deploy: { DeployCostWatchdog: "yes", DeployIamAuditor: "no", DeploySecurityScanner: "yes" },
    });
    expect(url).toContain("https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks/create/review?");
    expect(url).toContain("param_ExternalId=abc123");
    expect(url).toContain("param_Regions=us-east-1%2Cus-west-2");
    expect(url).toContain("param_OrgContext=a+HIPAA+org");
    expect(url).toContain("param_DeployCostWatchdog=yes");
    expect(url).toContain("param_DeploySecurityScanner=yes");
    expect(url).toContain(encodeURIComponent("https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com/cloudformation/v0.3.0/opsybots-onboarding.yaml"));
  });

  it("takes the supported home regions from the manifest", () => {
    // Pin the wiring, not the literal: homeRegions lives in agents.manifest.json and
    // `make check-agents` enforces that the CFN launch rule, the RegionToGeo mapping, the
    // terraform/artifacts buckets and this generated list all agree with it. A hardcoded array
    // here only breaks CI whenever a region is added, without catching anything those do not.
    expect(SUPPORTED_HOME_REGIONS).toBe(GENERATED_HOME_REGIONS);
    expect(SUPPORTED_HOME_REGIONS.length).toBeGreaterThan(0);
    // Pin the re-export wiring, not the literal: the version is generated from
    // agents.manifest.json by `make sync-agents`, and `make check-agents` already
    // enforces manifest/CFN/codegen coherence. A hardcoded literal here only
    // breaks CI on every release bump without catching anything.
    expect(DEFAULT_ARTIFACT_VERSION).toBe(GENERATED_DEFAULT_ARTIFACT_VERSION);
    expect(DEFAULT_ARTIFACT_VERSION).toMatch(/^v\d+\.\d+\.\d+$/);
  });
});

describe("ONBOARDING_STACK_NAME", () => {
  it("is the stack name baked into the launch URL", () => {
    expect(ONBOARDING_STACK_NAME).toBe("opsybots-onboarding");
    const url = buildLaunchUrl({
      launchRegion: "us-east-1",
      artifactVersion: "v0.3.0",
      dashboardPrincipalArn: "arn:aws:iam::999:role/hub",
      externalId: "abc123",
      scanRegions: "us-east-1",
      resourcePrefix: "opsybots",
      orgContext: "org",
      deploy: { DeployCostWatchdog: "yes", DeployIamAuditor: "no", DeploySecurityScanner: "no" },
    });
    expect(url).toContain(`stackName=${ONBOARDING_STACK_NAME}`);
  });
});
