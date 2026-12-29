// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  buildUpdateConsoleUrl,
  buildUpgradeStackCli,
  buildDisconnectStackCli,
  STACK_PARAM_NAMES,
  buildReconfigureStackCli,
  cliStackParamNames,
  shellSingleQuote,
  disconnectChanges,
  DEPLOY_PARAMS,
} from "./update-url";
import { keepOtherParametersQuery } from "./stack-parameters-query";

/** The three template parameters a customer rarely sets. Generated commands name them like every
 *  other parameter, with UsePreviousValue. */
const ADVANCED_PARAMS = ["ArtifactBucket", "PermissionsBoundaryArn", "AdditionalSigningProfileArns"] as const;

describe("buildUpdateConsoleUrl", () => {
  it("deep-links to the filtered stacks list (one click from Update)", () => {
    const url = buildUpdateConsoleUrl("us-east-1", "opsybots-onboarding");
    expect(url).toContain("us-east-1.console.aws.amazon.com/cloudformation/home");
    expect(url).toContain("#/stacks?filteringText=opsybots-onboarding");
  });
});

describe("buildUpgradeStackCli", () => {
  const cli = buildUpgradeStackCli("us-west-2", "opsybots-onboarding", "v0.6.0");
  it("targets the stack + region", () => {
    expect(cli).toContain("--stack-name opsybots-onboarding");
    expect(cli).toContain("--region us-west-2");
  });
  it("points the template-url at the latest version in the launch region", () => {
    expect(cli).toContain(
      "--template-url https://opsybots-artifacts-us-west-2.s3.us-west-2.amazonaws.com/cloudformation/v0.6.0/opsybots-onboarding.yaml",
    );
  });
  it("sets ArtifactVersion and keeps every other parameter through the stack's own list", () => {
    expect(cli).toBe(
      "aws cloudformation update-stack --stack-name opsybots-onboarding --region us-west-2 " +
        "--template-url https://opsybots-artifacts-us-west-2.s3.us-west-2.amazonaws.com/cloudformation/v0.6.0/opsybots-onboarding.yaml " +
        "--parameters ParameterKey=ArtifactVersion,ParameterValue=v0.6.0 " +
        "$(aws cloudformation describe-stacks --stack-name opsybots-onboarding --region us-west-2 --output text " +
        `--query '${keepOtherParametersQuery(["ArtifactVersion"])}') ` +
        "--capabilities CAPABILITY_NAMED_IAM",
    );
  });
  // A stack made before an agent existed has no Deploy<Agent> parameter, and CloudFormation refuses
  // UsePreviousValue for one the stack lacks, so a fixed list failed every update across a new-agent
  // boundary. Naming nothing but ArtifactVersion leaves each new parameter to its default, "yes" for
  // a released agent. It also fails safe when the read prints nothing: DashboardPrincipalArn and ExternalId
  // have no default, so CloudFormation refuses the update rather than reset anything.
  it("names no parameter of its own beyond ArtifactVersion", () => {
    const named = [...cli.matchAll(/ParameterKey=(\w+)/g)].map((m) => m[1]);
    expect(named).toEqual(["ArtifactVersion"]);
    for (const p of STACK_PARAM_NAMES) {
      if (p === "ArtifactVersion") continue;
      expect(cli).not.toContain(p);
    }
  });
  it("includes the named-IAM capability", () => {
    expect(cli).toContain("--capabilities CAPABILITY_NAMED_IAM");
  });
});

describe("buildDisconnectStackCli", () => {
  const cli = buildDisconnectStackCli("us-east-1", "opsybots-onboarding");
  it("sets every Deploy* param to no and keeps the rest", () => {
    expect(cli).toContain("ParameterKey=DeployCostWatchdog,ParameterValue=no");
    expect(cli).toContain("ParameterKey=DeployIamAuditor,ParameterValue=no");
    expect(cli).toContain("ParameterKey=DeploySecurityScanner,ParameterValue=no");
    expect(cli).toContain("ParameterKey=DeployDriftWatcher,ParameterValue=no");
    expect(cli).toContain("ParameterKey=ResourcePrefix,UsePreviousValue=true");
    expect(cli).toContain("ParameterKey=ArtifactVersion,UsePreviousValue=true");
  });
  it("does NOT change the template (keeps the deployed version's template)", () => {
    expect(cli).not.toContain("--template-url");
    expect(cli).toContain("--use-previous-template");
  });
});

describe("shellSingleQuote", () => {
  it("wraps plain values", () => {
    expect(shellSingleQuote("us-east-1,us-west-2")).toBe("'us-east-1,us-west-2'");
  });
  it("escapes embedded single quotes", () => {
    expect(shellSingleQuote("it's")).toBe("'it'\\''s'");
  });
});

describe("buildReconfigureStackCli", () => {
  const cli = buildReconfigureStackCli("us-east-1", "opsybots-onboarding", {
    DeployIamAuditor: "no",
    Regions: "us-east-1,us-west-2",
    OrgContext: "a HIPAA, regulated org",
  });
  it("keeps the deployed template (no version jump)", () => {
    expect(cli).toContain("--use-previous-template");
    expect(cli).not.toContain("--template-url");
  });
  it("carries comma/space values via single-quoted JSON", () => {
    expect(cli).toContain('{"ParameterKey":"Regions","ParameterValue":"us-east-1,us-west-2"}');
    expect(cli).toContain('{"ParameterKey":"OrgContext","ParameterValue":"a HIPAA, regulated org"}');
    expect(cli).toContain('{"ParameterKey":"DeployIamAuditor","ParameterValue":"no"}');
  });
  it("UsePreviousValue for every unchanged param", () => {
    const changed = new Set(["DeployIamAuditor", "Regions", "OrgContext"]);
    for (const p of STACK_PARAM_NAMES) {
      if (changed.has(p)) continue;
      expect(cli).toContain(`{"ParameterKey":"${p}","UsePreviousValue":true}`);
    }
  });
  it("includes the named-IAM capability", () => {
    expect(cli).toContain("--capabilities CAPABILITY_NAMED_IAM");
  });
});

describe("disconnectChanges", () => {
  it("sets every deploy param to no (all agents, not a stale subset)", () => {
    const changes = disconnectChanges();
    expect(changes).toHaveLength(DEPLOY_PARAMS.length);
    expect(changes.every((c) => c.value === "no")).toBe(true);
    expect(changes.map((c) => c.param)).toEqual([...DEPLOY_PARAMS]);
  });
});

/**
 * Every parameter a shipped agents template has ever declared. A shipped parameter is never removed
 * while a stack that has it can still update: the update command keeps every parameter the STACK has
 * as UsePreviousValue, which CloudFormation refuses for a parameter the new template lacks, so that
 * customer's update would fail. Add a name here when a release ships a new one; never delete one.
 */
const EVER_SHIPPED_PARAMETERS = [
  "DashboardPrincipalArn",
  "ExternalId",
  "Regions",
  "DeployCostWatchdog",
  "DeployIamAuditor",
  "DeploySecurityScanner",
  "DeployDriftWatcher",
  "DeployReliabilityScanner",
  "DeployThreatScanner",
  "DeployPerformanceScanner",
  "DeployCommitmentScanner",
  "DeploySunsetScanner",
  "DeployQuantumScanner",
  "ResourcePrefix",
  "ArtifactVersion",
  "OrgContext",
  "ArtifactBucket",
  "PermissionsBoundaryArn",
  "AdditionalSigningProfileArns",
] as const;

describe("STACK_PARAM_NAMES", () => {
  it("keeps every parameter a shipped template ever declared, so an older stack's update still applies", () => {
    for (const name of EVER_SHIPPED_PARAMETERS) {
      expect(STACK_PARAM_NAMES, `${name} was shipped and is gone from the template`).toContain(name);
    }
  });

  it("lists the advanced params, because check_agents Check 15 requires every template parameter", () => {
    for (const p of ADVANCED_PARAMS) expect(STACK_PARAM_NAMES).toContain(p);
  });
});

describe("the generated commands keep the advanced parameters (install package spec 4.12 item 4)", () => {
  it("names every template parameter, the three advanced ones included", () => {
    expect([...cliStackParamNames()].sort()).toEqual([...STACK_PARAM_NAMES].sort());
  });

  it("upgrades keeping ArtifactBucket, PermissionsBoundaryArn and AdditionalSigningProfileArns, through the stack's own list", () => {
    const cli = buildUpgradeStackCli("eu-west-1", "opsybots-onboarding", "v1.1.0");
    // The stack's own list excludes only ArtifactVersion, so each advanced parameter it has is kept.
    expect(cli).toContain(`--query '${keepOtherParametersQuery(["ArtifactVersion"])}'`);
    for (const p of ADVANCED_PARAMS) expect(cli).not.toContain(p);
    expect(cli).toContain("ParameterKey=ArtifactVersion,ParameterValue=v1.1.0");
  });

  it("disconnects and reconfigures without resetting a mirrored stack's bucket", () => {
    expect(buildDisconnectStackCli("eu-west-1", "opsybots-onboarding")).toContain(
      "ParameterKey=ArtifactBucket,UsePreviousValue=true",
    );
    expect(buildReconfigureStackCli("eu-west-1", "opsybots-onboarding", { Regions: "eu-west-1" })).toContain(
      '{"ParameterKey":"ArtifactBucket","UsePreviousValue":true}',
    );
  });
});
