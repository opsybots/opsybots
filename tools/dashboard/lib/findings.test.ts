// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import {
  groupBySeverity,
  affectedLabel,
  affectedNames,
  affectedTotal,
  isSuppressed,
  isPartiallySuppressed,
  suppressionDetails,
  isSuppressionPending,
  unlistedCount,
  openResources,
  resourcesHeading,
  resourceNoun,
} from "./findings";
import type { Finding, Severity } from "./schema/findings";

function f(over: Partial<Finding> & { severity: Severity; finding_id: string }): Finding {
  return {
    finding_id: over.finding_id,
    severity: over.severity,
    title: over.title ?? "t",
    description: over.description ?? "d",
    resource: over.resource ?? { type: "aws:iam:user", ids: ["a"], region: null },
    evidence: over.evidence ?? {},
    recommendation: over.recommendation ?? {
      summary: "s",
      confidence: "high",
      action_type: "manual_review",
      estimated_impact_usd_monthly: null,
    },
    tags: over.tags ?? [],
    metadata: over.metadata ?? null,
  };
}

describe("groupBySeverity", () => {
  it("orders bands critical→info, drops empty bands, keeps counts and intra-band order", () => {
    const findings = [
      f({ finding_id: "1", severity: "low" }),
      f({ finding_id: "2", severity: "critical" }),
      f({ finding_id: "3", severity: "critical" }),
      f({ finding_id: "4", severity: "low" }),
    ];
    const groups = groupBySeverity(findings);
    expect(groups.map((g) => g.severity)).toEqual(["critical", "low"]);
    expect(groups[0]!.count).toBe(2);
    expect(groups[0]!.findings.map((x) => x.finding_id)).toEqual(["2", "3"]);
    expect(groups[1]!.findings.map((x) => x.finding_id)).toEqual(["1", "4"]);
  });
  it("returns [] for no findings", () => {
    expect(groupBySeverity([])).toEqual([]);
  });
});

describe("affectedLabel", () => {
  it("single resource → short type", () => {
    expect(affectedLabel({ type: "aws:iam:access-key", ids: ["k1"] })).toBe("access key");
  });
  it("many resources → '<n> <short-type>s'", () => {
    expect(affectedLabel({ type: "aws:iam:access-key", ids: ["k1", "k2", "k3"] })).toBe("3 access keys");
  });
  // A naive `+ "s"` mangles five of the fleet's 75 resource types (#224).
  it("pluralizes a consonant-then-y type as -ies", () => {
    expect(affectedLabel({ type: "aws:iam:policy", ids: ["p1", "p2"] })).toBe("2 policies");
    expect(affectedLabel({ type: "aws:ds:directory", ids: ["d1", "d2"] })).toBe("2 directories");
    expect(affectedLabel({ type: "aws:ecr:repository", ids: ["r1", "r2"] })).toBe("2 repositories");
    expect(affectedLabel({ type: "aws:acm-pca:certificate-authority", ids: ["c1", "c2"] })).toBe(
      "2 certificate authorities",
    );
    expect(affectedLabel({ type: "aws:iam:account-password-policy", ids: ["a1", "a2"] })).toBe(
      "2 account password policies",
    );
  });
  it("leaves a vowel-then-y type on a plain -s", () => {
    expect(affectedLabel({ type: "aws:ec2:nat-gateway", ids: ["n1", "n2"] })).toBe("2 NAT gateways");
    expect(affectedLabel({ type: "aws:kms:key", ids: ["k1", "k2"] })).toBe("2 keys");
  });
  it("falls back to the bare type for an empty id list rather than '0 buckets'", () => {
    expect(affectedLabel({ type: "aws:s3:bucket", ids: [] })).toBe("bucket");
  });
});

describe("affectedNames", () => {
  it("returns every id when at or under the inline cap", () => {
    expect(affectedNames({ ids: ["a"] })).toEqual({ shown: ["a"], overflow: 0 });
    expect(affectedNames({ ids: ["a", "b", "c"] })).toEqual({ shown: ["a", "b", "c"], overflow: 0 });
  });
  it("caps at three and reports the remainder", () => {
    expect(affectedNames({ ids: ["a", "b", "c", "d", "e"] })).toEqual({
      shown: ["a", "b", "c"],
      overflow: 2,
    });
  });
  it("honors an explicit inlineMax", () => {
    expect(affectedNames({ ids: ["a", "b", "c"] }, 1)).toEqual({ shown: ["a"], overflow: 2 });
  });
  it("shows nothing for an empty id list", () => {
    expect(affectedNames({ ids: [] })).toEqual({ shown: [], overflow: 0 });
  });
});

describe("suppression accessors", () => {
  it("reads suppressed / partially_suppressed flags", () => {
    expect(isSuppressed(f({ finding_id: "1", severity: "low", metadata: { suppressed: true } }))).toBe(true);
    expect(isSuppressed(f({ finding_id: "2", severity: "low" }))).toBe(false);
    expect(
      isPartiallySuppressed(f({ finding_id: "3", severity: "low", metadata: { partially_suppressed: true } })),
    ).toBe(true);
  });
  it("returns the suppression detail object when present", () => {
    const finding = f({
      finding_id: "4",
      severity: "low",
      metadata: { suppressed: true, suppression: { mode: "ack", reason: "known" } },
    });
    expect(suppressionDetails(finding)).toEqual({ mode: "ack", reason: "known" });
  });
});

describe("unlistedCount", () => {
  const ids = (n: number) => Array.from({ length: n }, (_, i) => `r${i}`);
  const of = (listed: number, total: number | null | undefined, removed?: number) =>
    unlistedCount({
      resource: { ids: ids(listed), total_count: total },
      metadata: removed === undefined ? null : { suppression: { removed_resource_ids: ids(removed) } },
    });

  it("counts what the scanner found past the ids it could list", () => {
    expect(of(200, 214)).toBe(14);
    expect(of(2, 2)).toBe(0);
  });
  it("does not count the resources the last run took off as accepted", () => {
    expect(of(1, 3, 2)).toBe(0);
    expect(of(100, 214, 100)).toBe(14);
    expect(of(0, 214, 200)).toBe(14);
  });
  it("reads a finding with no recorded total as listing everything", () => {
    expect(of(200, null)).toBe(0);
    expect(of(200, undefined)).toBe(0);
    expect(of(1, null, 2)).toBe(0);
  });
});

describe("isSuppressionPending", () => {
  it("is true only when metadata.suppression_pending === true", () => {
    expect(isSuppressionPending(f({ finding_id: "x", severity: "high", metadata: { suppression_pending: true } }))).toBe(true);
    expect(isSuppressionPending(f({ finding_id: "x", severity: "high", metadata: { suppression_pending: false } }))).toBe(false);
    expect(isSuppressionPending(f({ finding_id: "x", severity: "high", metadata: null }))).toBe(false);
  });
});

describe("affectedTotal", () => {
  it("prefers the scanner total when recorded", () => {
    expect(affectedTotal({ ids: ["a", "b"], total_count: 214 })).toBe(214);
  });
  it("falls back to the id count when absent or null", () => {
    // Every finding written before #226 has no total_count, permanently.
    expect(affectedTotal({ ids: ["a", "b"] })).toBe(2);
    expect(affectedTotal({ ids: ["a", "b"], total_count: null })).toBe(2);
  });
});

describe("affectedLabel with a truncated finding", () => {
  it("states what the scanner found, not what the payload holds", () => {
    const ids = Array.from({ length: 200 }, (_, i) => `g${i}`);
    expect(affectedLabel({ type: "aws:logs:log-group", ids, total_count: 214 })).toBe(
      "214 log groups",
    );
  });
  it("is unchanged when nothing was truncated", () => {
    expect(affectedLabel({ type: "aws:s3:bucket", ids: ["a", "b"], total_count: 2 })).toBe(
      "2 buckets",
    );
  });
});

describe("affectedNames with a truncated finding", () => {
  it("counts overflow against the scanner total", () => {
    const ids = Array.from({ length: 200 }, (_, i) => `g${i}`);
    const { shown, overflow } = affectedNames({ ids, total_count: 214 });
    expect(shown).toEqual(["g0", "g1", "g2"]);
    expect(overflow).toBe(211);
  });
  it("is unchanged when no total is recorded", () => {
    expect(affectedNames({ ids: ["a", "b", "c", "d", "e"] })).toEqual({
      shown: ["a", "b", "c"],
      overflow: 2,
    });
  });
});

describe("resourcesHeading", () => {
  it.each([
    [29, 0, "29 functions"], [23, 2, "21 of 23 functions still open"], [2, 0, "2 functions"],
  ])("heads %s with %s suppressed", (total, suppressed, expected) => {
    expect(resourcesHeading("aws:lambda:function", total, suppressed)).toBe(expected);
  });

  // A scan stores a placeholder with a total of 1 for something that is missing.
  it.each([
    ["aws:guardduty:detector", "Detector"],
    ["aws:lambda:function", "Function"],
    ["aws:ec2:eip", "Elastic IP"],
    ["aws:ec2:vpc", "VPC"],
  ])("heads one %s, or none, with the noun alone", (type, noun) => {
    expect(resourcesHeading(type, 1, 0)).toBe(noun);
    expect(resourcesHeading(type, 0, 0)).toBe(noun);
  });
});

describe("openResources", () => {
  it("puts the names the recommendation mentions first, in its order", () => {
    const ids = ["fn-1", "fn-2", "fn-3", "fn-4"];
    expect(openResources(ids, ["fn-2"], "Fix fn-4, fn-2 and then fn-3.")).toEqual(["fn-4", "fn-3", "fn-1"]);
  });

  it("keeps a repeated name and the order of the rest", () => {
    const ids = ["fn-1", "fn-2", "fn-3", "fn-2"];
    expect(openResources(ids, [], "Start with fn-2.")).toEqual(["fn-2", "fn-2", "fn-1", "fn-3"]);
    expect(ids).toEqual(["fn-1", "fn-2", "fn-3", "fn-2"]);
  });
});

describe("resourceNoun", () => {
  it.each([
    ["aws:rds:db", "database"],
    ["aws:ec2:eip", "Elastic IP"],
    ["aws:elasticloadbalancingv2:loadbalancer", "load balancer"],
    ["aws:apigateway:restapi", "REST API"],
    ["aws:wafv2:webacl", "web ACL"],
    ["aws:cognito-idp:userpool", "user pool"],
    ["aws:apigateway:domainname", "domain name"],
    ["aws:autoscaling:groupName", "group"],
    ["aws:savingsplans:savingsplan", "savings plan"],
    ["aws:ec2:vpc", "VPC"],
    ["aws:iam:mfa-device", "MFA device"],
    ["aws:ec2:nat-gateway", "NAT gateway"],
    ["aws:ec2:vpn-connection", "VPN connection"],
    ["aws:compute-optimizer:ec2", "EC2 instance"],
    ["aws:compute-optimizer:asg", "Auto Scaling group"],
    ["aws:compute-optimizer:ebs", "EBS volume"],
    ["aws:compute-optimizer:lambda", "Lambda function"],
    ["aws:compute-optimizer:ecs", "ECS service"],
    ["aws:compute-optimizer:rds", "RDS database"],
    ["aws:accessanalyzer:AWS::EFS::FileSystem", "file system"],
    ["aws:accessanalyzer:AWS::Lambda::LayerVersion", "layer"],
    ["aws:lambda:Function", "function"],
    ["aws:ec2:security-group-rule", "security group rule"],
    ["aws:x:some_thing", "some thing"],
  ])("reads %s as %s", (type, noun) => {
    expect(resourceNoun(type)).toBe(noun);
  });

  it.each([
    ["aws:rds:db", "2 databases"],
    ["aws:ec2:vpc", "2 VPCs"],
    ["aws:iam:policy", "2 policies"],
    ["aws:ec2:eip", "2 Elastic IPs"],
  ])("pluralizes %s as %s", (type, words) => {
    expect(affectedLabel({ type, ids: ["a", "b"] })).toBe(words);
    expect(resourcesHeading(type, 2, 0)).toBe(words);
  });
});
