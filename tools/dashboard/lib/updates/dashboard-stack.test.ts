// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DASHBOARD_ROOT } from "@/test/source-scan";
import {
  DASHBOARD_SETTING_LABELS,
  DASHBOARD_STACK_PARAM_NAMES,
  dashboardLinkPrefilled,
  dashboardStackConsoleUrl,
  dashboardTemplateUrl,
  dashboardUpdateCli,
  ownStack,
  stackEventsUrl,
} from "./dashboard-stack";

/**
 * The dashboard stack's own update links and command (customer-edition check-in and updates spec
 * 4.7 steps 2 and 5, 4.8). Pure: `ownStack` reads an injected env object, so nothing here needs
 * the environment, the network or AWS.
 */

const STACK_ID =
  "arn:aws:cloudformation:eu-west-1:123456789012:stack/opsybots-dashboard/6c5e2a40-1b7f-11ef-9f3a-0a1b2c3d4e5f";

/** The template the running stack was created from, relative to the dashboard root. */
const DASHBOARD_TEMPLATE = join(DASHBOARD_ROOT, "..", "..", "cloudformation", "opsybots-dashboard.yaml");

/** The keys of the template's top-level `Parameters:` block: the two-space indented
 *  `Name:` lines between `Parameters:` and the next top-level key. Comments and blank lines at any
 *  indent are skipped, so a column-zero comment cannot end the block early. */
function templateParameterNames(): string[] {
  const lines = readFileSync(DASHBOARD_TEMPLATE, "utf8").split("\n");
  const starts = lines.flatMap((l, i) => (/^Parameters:\s*$/.test(l) ? [i] : []));
  expect(starts, "the template has exactly one top-level Parameters: block").toHaveLength(1);
  const names: string[] = [];
  for (const line of lines.slice(starts[0]! + 1)) {
    if (line.trim() === "" || line.startsWith("#")) continue;
    if (/^\S/.test(line)) break; // the next top-level key
    const m = /^ {2}([A-Za-z0-9]+):$/.exec(line);
    if (m) names.push(m[1]!);
  }
  return names;
}

describe("ownStack", () => {
  it("reads the stack id, the region and the artifact bucket from the environment", () => {
    expect(
      ownStack({
        OPSYBOTS_STACK_ID: STACK_ID,
        AWS_REGION: "eu-west-1",
        OPSYBOTS_ARTIFACT_BUCKET: "acme-opsybots-mirror",
      }),
    ).toEqual({
      stackId: STACK_ID,
      region: "eu-west-1",
      bucket: "acme-opsybots-mirror",
      ownBucket: true,
    });
  });

  it("falls back to OpsyBots' bucket in the region when the bucket is empty", () => {
    expect(
      ownStack({ OPSYBOTS_STACK_ID: STACK_ID, AWS_REGION: "us-east-1", OPSYBOTS_ARTIFACT_BUCKET: "" }),
    ).toEqual({
      stackId: STACK_ID,
      region: "us-east-1",
      bucket: "opsybots-artifacts-us-east-1",
      ownBucket: false,
    });
  });

  it("falls back to OpsyBots' bucket when the bucket is unset or only whitespace", () => {
    for (const bucket of [undefined, "   "]) {
      const own = ownStack({ AWS_REGION: "ap-southeast-2", OPSYBOTS_ARTIFACT_BUCKET: bucket });
      expect(own.bucket).toBe("opsybots-artifacts-ap-southeast-2");
      expect(own.ownBucket).toBe(false);
    }
  });

  it("has no stack id when none is set (local development, or an install that predates it)", () => {
    for (const id of [undefined, "", "  "]) {
      expect(ownStack({ OPSYBOTS_STACK_ID: id, AWS_REGION: "us-east-1" }).stackId).toBeNull();
    }
  });

  it("has no region when none is set, and then no usable bucket either", () => {
    for (const region of [undefined, ""]) {
      const own = ownStack({ OPSYBOTS_STACK_ID: STACK_ID, AWS_REGION: region });
      expect(own.region).toBeNull();
      // The default bucket is named by region, so without one there is nothing to name. Callers
      // check `region === null` and hide the link; the empty string never reaches a URL as text.
      expect(own.bucket).toBe("");
      expect(own.ownBucket).toBe(false);
    }
  });

  it("with an empty environment reports nothing, and no field reads as null or undefined text", () => {
    const own = ownStack({});
    expect(own).toEqual({ stackId: null, region: null, bucket: "", ownBucket: false });
    expect(JSON.stringify(Object.values(own).filter((v) => typeof v === "string"))).not.toMatch(
      /null|undefined/,
    );
  });

  it("keeps a customer's own bucket even when the region is unknown", () => {
    expect(ownStack({ OPSYBOTS_ARTIFACT_BUCKET: "acme-mirror" })).toEqual({
      stackId: null,
      region: null,
      bucket: "acme-mirror",
      ownBucket: true,
    });
  });

  it("defaults to the process environment", () => {
    // Shape only: whatever the runner's environment holds, the result is well formed.
    const own = ownStack();
    expect(typeof own.bucket).toBe("string");
    expect(typeof own.ownBucket).toBe("boolean");
  });
});

describe("dashboardTemplateUrl", () => {
  it("names the dashboard template under the version, in the given bucket and region", () => {
    expect(dashboardTemplateUrl("us-east-1", "opsybots-artifacts-us-east-1", "v0.43.0")).toBe(
      "https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com/cloudformation/v0.43.0/opsybots-dashboard.yaml",
    );
  });

  it("uses a customer's own bucket as given", () => {
    expect(dashboardTemplateUrl("eu-west-1", "acme-opsybots-mirror", "v0.43.0")).toBe(
      "https://acme-opsybots-mirror.s3.eu-west-1.amazonaws.com/cloudformation/v0.43.0/opsybots-dashboard.yaml",
    );
  });

  it("follows what ownStack reports for both bucket cases", () => {
    const own = ownStack({ AWS_REGION: "eu-central-1" });
    expect(dashboardTemplateUrl(own.region!, own.bucket, "v0.43.0")).toContain(
      "//opsybots-artifacts-eu-central-1.s3.eu-central-1.amazonaws.com/",
    );
    const mirrored = ownStack({ AWS_REGION: "eu-central-1", OPSYBOTS_ARTIFACT_BUCKET: "acme-mirror" });
    expect(dashboardTemplateUrl(mirrored.region!, mirrored.bucket, "v0.43.0")).toContain(
      "//acme-mirror.s3.eu-central-1.amazonaws.com/",
    );
  });
});

describe("dashboardStackConsoleUrl", () => {
  it("opens the stack itself, with the id percent-encoded in the fragment", () => {
    const url = dashboardStackConsoleUrl("eu-west-1", STACK_ID);
    expect(url).toBe(
      "https://eu-west-1.console.aws.amazon.com/cloudformation/home?region=eu-west-1" +
        `#/stacks/stackinfo?stackId=${encodeURIComponent(STACK_ID)}`,
    );
    // ':' and '/' of the ARN are encoded, so the fragment's own query stays one parameter.
    expect(url).toContain("stackId=arn%3Aaws%3Acloudformation%3Aeu-west-1%3A123456789012%3Astack%2F");
  });

  it("with no stack id lands on the stacks list, never on a link naming null", () => {
    const url = dashboardStackConsoleUrl("us-east-1", null);
    expect(url).toBe(
      "https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks",
    );
    expect(url).not.toMatch(/null|undefined/);
  });

  it("with the stack id and a template, opens the update with the template filled in", () => {
    // The shape checked in the live console on 2026-10-20: the wizard's first page opened with
    // Replace existing template chosen and the address in the Amazon S3 URL box.
    const template = dashboardTemplateUrl("eu-west-1", "opsybots-artifacts-eu-west-1", "v0.43.0");
    const url = dashboardStackConsoleUrl("eu-west-1", STACK_ID, template);
    expect(url).toBe(
      "https://eu-west-1.console.aws.amazon.com/cloudformation/home?region=eu-west-1" +
        `#/stacks/update/template?stackId=${encodeURIComponent(STACK_ID)}&templateURL=${encodeURIComponent(template)}`,
    );
    // Both values are encoded, so neither one's ':', '/' or '.' can break the fragment's own query.
    expect(url).toContain("templateURL=https%3A%2F%2Fopsybots-artifacts-eu-west-1.s3.eu-west-1.amazonaws.com%2Fcloudformation%2Fv0.43.0%2F");
    expect(dashboardLinkPrefilled(STACK_ID, template)).toBe(true);
  });

  it("with a template but no stack id, still lands on the stacks list, which is not pre-filled", () => {
    const template = dashboardTemplateUrl("us-east-1", "opsybots-artifacts-us-east-1", "v0.43.0");
    expect(dashboardStackConsoleUrl("us-east-1", null, template)).toBe(
      "https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks",
    );
    expect(dashboardLinkPrefilled(null, template)).toBe(false);
    expect(dashboardLinkPrefilled(STACK_ID, null)).toBe(false);
  });

  it("with the environment ownStack reads from a local run, still emits a clean link", () => {
    const own = ownStack({ AWS_REGION: "us-east-1" });
    expect(dashboardStackConsoleUrl(own.region!, own.stackId)).toBe(
      "https://us-east-1.console.aws.amazon.com/cloudformation/home?region=us-east-1#/stacks",
    );
  });
});

describe("stackEventsUrl", () => {
  it("stackEventsUrl encodes the ARN", () => {
    const nested = "arn:aws:cloudformation:eu-west-1:123456789012:stack/opsybots-dashboard-AgentsStack-ABC/1a2b3c4d";
    expect(stackEventsUrl("eu-west-1", nested)).toBe(
      "https://eu-west-1.console.aws.amazon.com/cloudformation/home?region=eu-west-1#/stacks/events?stackId=" +
        encodeURIComponent(nested),
    );
    expect(stackEventsUrl("eu-west-1", nested)).toContain("arn%3Aaws%3Acloudformation%3Aeu-west-1%3A123456789012%3Astack%2F");
  });
});

describe("dashboardUpdateCli", () => {
  const URL = dashboardTemplateUrl("us-east-1", "opsybots-artifacts-us-east-1", "v0.43.0");

  it("is one update-stack call against the new template, with the IAM and AUTO_EXPAND capabilities", () => {
    const cli = dashboardUpdateCli("us-east-1", "opsybots-dashboard", URL);
    expect(cli.startsWith("aws cloudformation update-stack --stack-name opsybots-dashboard --region us-east-1 ")).toBe(
      true,
    );
    expect(cli).toContain(`--template-url ${URL} `);
    expect(cli.endsWith(" --capabilities CAPABILITY_NAMED_IAM CAPABILITY_AUTO_EXPAND")).toBe(true);
    expect(cli).not.toContain("--use-previous-template");
    expect(cli).not.toContain("\n");
  });

  it("names every one of the 20 parameters exactly once, each as UsePreviousValue", () => {
    expect(DASHBOARD_STACK_PARAM_NAMES).toHaveLength(20);
    const cli = dashboardUpdateCli("us-east-1", "opsybots-dashboard", URL);
    for (const name of DASHBOARD_STACK_PARAM_NAMES) {
      const token = `ParameterKey=${name},UsePreviousValue=true`;
      expect(cli.split(token).length - 1, name).toBe(1);
    }
    expect(cli.match(/ParameterKey=/g)).toHaveLength(DASHBOARD_STACK_PARAM_NAMES.length);
    expect(cli).not.toContain("ParameterValue");
  });

  it("takes the stack's ARN as one unquoted word, as the loader passes it", () => {
    // update-stack accepts the stack id as readily as its name, and the id cannot match another stack.
    const cli = dashboardUpdateCli("eu-west-1", STACK_ID, URL);
    expect(cli).toContain(`--stack-name ${STACK_ID} `);
    expect(cli).not.toContain("'");
  });

  it("is given the default stack name by its caller when the stack id is unknown, never null", () => {
    // The loader's rule: ownStack().stackId is null locally, so it passes the stack's documented default.
    const own = ownStack({ AWS_REGION: "us-east-1" });
    const cli = dashboardUpdateCli("us-east-1", own.stackId ?? "opsybots-dashboard", URL);
    expect(cli).toContain("--stack-name opsybots-dashboard ");
    expect(cli).not.toMatch(/null|undefined/);
  });

  it("leaves plain values unquoted so the command reads and copies cleanly", () => {
    const cli = dashboardUpdateCli("eu-west-1", "Acme-Ops2", URL);
    expect(cli).not.toContain("'");
    expect(cli).toContain("--stack-name Acme-Ops2 ");
  });

  it("single-quotes a value with a shell metacharacter, so it cannot run anything", () => {
    const cli = dashboardUpdateCli("us-east-1", "x; touch /tmp/pwned", `${URL}?a=b&c=$(id)`);
    expect(cli).toContain("--stack-name 'x; touch /tmp/pwned' ");
    expect(cli).toContain(`--template-url '${URL}?a=b&c=$(id)' `);
    const quoted = dashboardUpdateCli("us-east-1", "it's", URL);
    expect(quoted).toContain("--stack-name 'it'\\''s' ");
  });
});

/**
 * Every parameter a shipped dashboard template has ever declared, except the ones in DROPPED_PARAMETERS
 * below (lib/updates/dashboard-stack.ts says what those cost an older dashboard). A shipped parameter is never removed
 * while any supported update source still names it: updates skip releases, and every older dashboard's
 * update command names every parameter it shipped with as UsePreviousValue, which CloudFormation refuses
 * for a parameter the new template lacks, so that customer's update would fail. Add a name here when a
 * release ships a new one; never delete one while a dashboard that names it can still update.
 */
const EVER_SHIPPED_PARAMETERS = [
  "OrganizationName",
  "AdminEmail",
  "DomainName",
  "CertificateArn",
  "HostedZoneId",
  "DisableExecuteApiEndpoint",
  "ReportSenderEmail",
  "AlarmEmail",
  "EnableWaf",
  "ResourcePrefix",
  "ArtifactBucket",
  "PermissionsBoundaryArn",
  "AdditionalSigningProfileArns",
  "ScanThisAccount",
  "ScanRegions",
  "OrgContext",
  "AgentsResourcePrefix",
  "AgentsExternalId",
  "EnableAgentAccess",
  "CheckForUpdates",
] as const;

/**
 * The parameters dropped on purpose, each release's decision written down in lib/updates/dashboard-stack.ts:
 * LicenseKey in v2.0.0, the rest in the release after v2.3.0. A name here must never come back with
 * another meaning, because an older dashboard's command would then apply a value nobody chose for it.
 */
const DROPPED_PARAMETERS = [
  "LicenseKey",
  "DeployCostWatchdog",
  "DeployIamAuditor",
  "DeploySecurityScanner",
  "DeployDriftWatcher",
  "DeployReliabilityScanner",
  "DeployPerformanceScanner",
  "DeployCommitmentScanner",
  "DeploySunsetScanner",
  "DeployThreatScanner",
  "DeployQuantumScanner",
  "AgentsTemplateUrl",
  "AgentsArtifactVersion",
] as const;

/** The labels CloudFormation's form shows, by parameter, from the template's ParameterLabels. */
function templateLabels(): Map<string, string> {
  const text = readFileSync(DASHBOARD_TEMPLATE, "utf8");
  const block = text.slice(text.indexOf("    ParameterLabels:\n"), text.indexOf("\nParameters:\n"));
  return new Map([...block.matchAll(/^ {6}(\w+): \{ default: "?([^"}]+?)"? \}$/gm)].map((m) => [m[1]!, m[2]!]));
}

describe("DASHBOARD_SETTING_LABELS", () => {
  it("are the names the CloudFormation form shows, so a page never sends anyone to a setting they cannot find", () => {
    const labels = templateLabels();
    expect(labels.size).toBe(DASHBOARD_STACK_PARAM_NAMES.length);
    for (const [name, label] of Object.entries(DASHBOARD_SETTING_LABELS)) {
      expect(labels.get(name), name).toBe(label);
    }
  });
});

describe("DASHBOARD_STACK_PARAM_NAMES", () => {
  it("leaves out every parameter that was dropped", () => {
    const declared = new Set(templateParameterNames());
    expect(DROPPED_PARAMETERS.filter((name) => declared.has(name))).toEqual([]);
  });

  it("keeps every parameter a shipped template ever declared, except those dropped on purpose", () => {
    const declared = new Set(templateParameterNames());
    for (const name of EVER_SHIPPED_PARAMETERS) {
      expect(declared.has(name), `${name} was shipped and is gone from the template`).toBe(true);
    }
  });

  it("reads at least the parameters the brief lists, so the comparison below is not vacuous", () => {
    expect(templateParameterNames().length).toBeGreaterThanOrEqual(14);
  });

  it("are exactly the parameters cloudformation/opsybots-dashboard.yaml declares", () => {
    // Every parameter must be named: CloudFormation resolves an omitted one to its default, so a
    // missing name silently reverts that setting on the customer's next update (the same rule
    // check-agents Check 15 enforces for the onboarding template).
    expect(new Set(DASHBOARD_STACK_PARAM_NAMES)).toEqual(new Set(templateParameterNames()));
  });

  it("lists no name twice", () => {
    expect(new Set(DASHBOARD_STACK_PARAM_NAMES).size).toBe(DASHBOARD_STACK_PARAM_NAMES.length);
  });
});
