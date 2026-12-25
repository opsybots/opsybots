// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DASHBOARD_ROOT } from "@/test/source-scan";

/**
 * What the dashboard template gives the web function for the Updates page (customer-edition
 * check-in and updates spec 4.8): the stack's own id, the artifact bucket, and a read-only grant on
 * the stack's own ARN. Reads the template as text, like `dashboard-stack.test.ts`, so nothing here
 * needs AWS or a YAML parser. `tools/manifest/tests/test_dashboard_template.py` pins the same
 * statements and environment from the parsed side.
 */

const DASHBOARD_TEMPLATE = join(DASHBOARD_ROOT, "..", "..", "cloudformation", "opsybots-dashboard.yaml");

const TEMPLATE_LINES = readFileSync(DASHBOARD_TEMPLATE, "utf8").split("\n");

/** A comment line carries no configuration, so a word in one must not count as a grant or a variable. */
function withoutComments(lines: string[]): string[] {
  return lines.filter((l) => !/^\s*#/.test(l));
}

/** The lines of one top-level resource: from its two-space `Name:` line to the next line at column
 *  zero or two, which is the next resource or a section comment. Comments inside are dropped. */
function resourceBlock(name: string): string[] {
  const starts = TEMPLATE_LINES.flatMap((l, i) => (l === `  ${name}:` ? [i] : []));
  expect(starts, `the template declares ${name} exactly once`).toHaveLength(1);
  const rest = TEMPLATE_LINES.slice(starts[0]! + 1);
  const end = rest.findIndex((l) => /^ {0,2}\S/.test(l));
  return withoutComments(end === -1 ? rest : rest.slice(0, end));
}

/** A function's `Environment: Variables:` map as name -> the value text after the colon. Only the
 *  ten-space keys count, so the lines of a multi-line `!If` value are not read as variables. */
function environmentOf(resource: string): Record<string, string> {
  const block = resourceBlock(resource);
  const header = block.findIndex((l) => l === "        Variables:");
  expect(header, `${resource} sets an Environment: Variables: block`).toBeGreaterThanOrEqual(0);
  const vars: Record<string, string> = {};
  for (const line of block.slice(header + 1)) {
    if (/^ {0,8}\S/.test(line)) break; // the next key at or above `Variables:`
    const m = /^ {10}([A-Za-z0-9_]+):\s*(.*)$/.exec(line);
    if (m) vars[m[1]!] = m[2]!;
  }
  return vars;
}

/** One statement of a role's inline policy, as the lines under its `- Sid:` marker, up to the next
 *  statement. The statements sit at 14 spaces under `Statement:`. */
function statementOf(role: string, sid: string): string[] {
  const block = resourceBlock(role);
  const start = block.findIndex((l) => l === `              - Sid: ${sid}`);
  expect(start, `${role} has a ${sid} statement`).toBeGreaterThanOrEqual(0);
  const rest = block.slice(start + 1);
  const end = rest.findIndex((l) => /^ {0,14}\S/.test(l));
  return end === -1 ? rest : rest.slice(0, end);
}

describe("the web function's environment", () => {
  it("names the stack it runs in and the bucket it loads its code from", () => {
    const vars = environmentOf("WebFunction");
    expect(vars["OPSYBOTS_STACK_ID"]).toBe('!Ref "AWS::StackId"');
    // Unset (never an empty string) when the stack loads from OpsyBots' bucket, like REPORT_FROM_EMAIL.
    expect(vars["OPSYBOTS_ARTIFACT_BUCKET"]).toBe('!If [UseDefaultArtifactBucket, !Ref "AWS::NoValue", !Ref ArtifactBucket]');
  });

  it("is the only function that carries them", () => {
    for (const other of ["JobsFunction", "InstallFunction"]) {
      const vars = environmentOf(other);
      expect(Object.keys(vars), other).not.toContain("OPSYBOTS_STACK_ID");
      expect(Object.keys(vars), other).not.toContain("OPSYBOTS_ARTIFACT_BUCKET");
    }
  });
});

describe("the report sender", () => {
  it("reaches the jobs function, which sends, and the web function, which says whether email works", () => {
    for (const name of ["WebFunction", "JobsFunction"]) {
      expect(environmentOf(name)["REPORT_FROM_EMAIL"], name).toBe(
        '!If [HasReportSender, !Ref ReportSenderEmail, !Ref "AWS::NoValue"]',
      );
    }
  });
});

describe("the update check setting", () => {
  it("reaches the two functions that check, and not the install function", () => {
    for (const name of ["WebFunction", "JobsFunction"]) {
      expect(environmentOf(name)["OPSYBOTS_CHECK_FOR_UPDATES"], name).toBe("!Ref CheckForUpdates");
    }
    expect(Object.keys(environmentOf("InstallFunction"))).not.toContain("OPSYBOTS_CHECK_FOR_UPDATES");
  });
});

describe("the dashboard role's read of its own stack", () => {
  const OWN_STACK = "arn:aws:cloudformation:${AWS::Region}:${AWS::AccountId}:stack/${AWS::StackName}/*";

  it("allows DescribeStacks and DescribeStackEvents on the stack's own ARN and nothing else", () => {
    const stmt = statementOf("DashboardRole", "OwnStackStatus");
    expect(stmt.map((l) => l.trim())).toEqual([
      "Effect: Allow",
      'Action: ["cloudformation:DescribeStacks", "cloudformation:DescribeStackEvents"]',
      `Resource: !Sub "${OWN_STACK}"`,
    ]);
  });

  it("holds no other CloudFormation action anywhere in the role", () => {
    const actions = new Set(
      withoutComments(resourceBlock("DashboardRole"))
        .join("\n")
        .match(/cloudformation:[A-Za-z*]+/g) ?? [],
    );
    expect([...actions].sort()).toEqual(["cloudformation:DescribeStackEvents", "cloudformation:DescribeStacks"]);
  });

  it("is the same resource the install role's status read names", () => {
    const install = statementOf("InstallRole", "StackStatus").map((l) => l.trim());
    expect(install).toContain(`Resource: !Sub "${OWN_STACK}"`);
  });
});
