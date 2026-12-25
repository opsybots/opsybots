// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { consoleUrlFor } from "./aws-console";

describe("consoleUrlFor", () => {
  it("links an EC2 instance in its own region", () => {
    const url = consoleUrlFor("aws:ec2:instance", "i-0abc", "eu-west-1")!;
    expect(url).toContain("eu-west-1.console.aws.amazon.com/ec2");
    expect(url).toContain("i-0abc");
  });

  it("sends a security-group-rule finding to the security GROUP page", () => {
    // The type says "rule" but the scanner's resource_ids are group ids.
    const url = consoleUrlFor("aws:ec2:security-group-rule", "sg-0abc", "us-east-1")!;
    expect(url).toContain("SecurityGroup:groupId=sg-0abc");
  });

  it("links IAM at the global endpoint, since IAM has no region", () => {
    const url = consoleUrlFor("aws:iam:user", "ci-deploy", "eu-west-1")!;
    expect(url).toContain("us-east-1.console.aws.amazon.com/iam");
    expect(url).toContain("ci-deploy");
  });

  it("returns null for a type not on the allowlist, rather than guessing", () => {
    // A link that looks like it lands on the resource and does not is worse than plain text.
    expect(consoleUrlFor("aws:savingsplans:coverage", "compute-coverage", "us-east-1")).toBeNull();
    expect(consoleUrlFor("aws:ecs:service", "web", "us-east-1")).toBeNull();
    expect(consoleUrlFor("aws:logs:log-group", "/aws/lambda/fn", "us-east-1")).toBeNull();
    expect(consoleUrlFor("aws:ecr:repository", "api", "us-east-1")).toBeNull();
  });

  it("returns null when a regional type has no region", () => {
    expect(consoleUrlFor("aws:ec2:instance", "i-0abc", null)).toBeNull();
  });

  it("still links a global type with no region", () => {
    expect(consoleUrlFor("aws:iam:role", "batch-runner", null)).toContain("batch-runner");
  });

  // The region and the id come from a finding, which whoever controls the scanned account can write.
  it("returns null for a region that is not one, which would choose the link's host", () => {
    for (const region of ["evil.example/login?", "evil.example#", "us-east-1.evil.example", "", "us-east-1/", "US-EAST-1"]) {
      for (const type of ["aws:ec2:instance", "aws:lambda:function", "aws:s3:bucket", "aws:rds:db"]) {
        expect(consoleUrlFor(type, "x", region)).toBeNull();
      }
    }
  });

  // Names every object has. Looked up plainly, "constructor" returned the id itself as the link.
  it("returns null for a type that is a built-in name", () => {
    for (const type of ["constructor", "toString", "valueOf", "hasOwnProperty", "__proto__", "__defineGetter__"]) {
      expect(consoleUrlFor(type, "https://evil.example/login", "us-east-1")).toBeNull();
    }
  });

  it("keeps every id inside its own part of the link", () => {
    for (const type of ["aws:ec2:instance", "aws:ec2:volume", "aws:ec2:security-group-rule", "aws:lambda:function", "aws:iam:user"]) {
      const url = new URL(consoleUrlFor(type, "x/../y?z#w&v", "us-gov-west-1")!);
      expect(url.host).toMatch(/\.console\.aws\.amazon\.com$/);
      expect(url.href).toContain("x%2F..%2Fy%3Fz%23w%26v");
    }
  });

  it("returns null for an empty id", () => {
    expect(consoleUrlFor("aws:ec2:instance", "", "us-east-1")).toBeNull();
  });

  it("encodes an id that would otherwise break the URL", () => {
    const url = consoleUrlFor("aws:s3:bucket", "my bucket/name", "us-east-1")!;
    expect(url).not.toContain(" ");
    expect(url).toContain("%2F");
  });

  // THE assertion that ties this to the fixture correction: the demo fixtures emitted
  // "ec2:instance" for a long time. Coercing it here would have hidden that drift.
  it("rejects a type that is not the documented aws:service:resource shape", () => {
    expect(consoleUrlFor("ec2:instance", "i-0abc", "us-east-1")).toBeNull();
    expect(consoleUrlFor("s3:bucket", "b", "us-east-1")).toBeNull();
  });
});
