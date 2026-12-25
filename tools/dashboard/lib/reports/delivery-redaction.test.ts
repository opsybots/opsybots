// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import type { PriorityRow } from "@/lib/brief-compose";
import { redactPrioritiesForDelivery, HIDDEN } from "./delivery-redaction";

function row(over: Partial<PriorityRow> = {}): PriorityRow {
  return {
    rank: 1,
    title: "A finding",
    rationale: "Do something about it.",
    severity: "high",
    pillarId: "operations",
    agentId: "sunset-scanner",
    findingIds: ["f1"],
    resources: [],
    impactUsd: null,
    ...over,
  };
}

describe("redactPrioritiesForDelivery", () => {
  it("masks the identifier out of the exact shape #251 reported", () => {
    // sunset-scanner emits: f"EKS cluster {name} on Kubernetes {version} nearing/past standard
    // support in {region}". When the contract repairs a leaking model title it substitutes this
    // string verbatim, which is the leak this module exists to close.
    const { rows, redactions } = redactPrioritiesForDelivery([
      row({
        title: "EKS cluster prod-eks-01 on Kubernetes 1.28 nearing standard support end in us-east-1",
        rationale: "Upgrade prod-eks-01 to a supported version.",
        resources: ["aws:eks:cluster:prod-eks-01"],
      }),
    ]);
    expect(rows[0]!.title).toBe(
      `EKS cluster ${HIDDEN} on Kubernetes 1.28 nearing standard support end in us-east-1`,
    );
    expect(rows[0]!.rationale).toBe(`Upgrade ${HIDDEN} to a supported version.`);
    expect(redactions).toBe(2);
  });

  it("masks the full aws:service:kind:id form as well as the bare id", () => {
    const { rows } = redactPrioritiesForDelivery([
      row({
        title: "aws:s3:bucket:acme-prod-backups has no lifecycle policy",
        resources: ["aws:s3:bucket:acme-prod-backups"],
      }),
    ]);
    expect(rows[0]!.title).toBe(`${HIDDEN} has no lifecycle policy`);
  });

  it("masks every occurrence in one field", () => {
    const { rows, redactions } = redactPrioritiesForDelivery([
      row({
        title: "prod-eks-01 and prod-eks-01 again",
        resources: ["aws:eks:cluster:prod-eks-01"],
      }),
    ]);
    expect(rows[0]!.title).toBe(`${HIDDEN} and ${HIDDEN} again`);
    expect(redactions).toBe(1); // one FIELD masked, however many hits it held
  });

  it("masks a dictionary-word resource name that the brief contract's filter skips", () => {
    // The contract requires a digit or one of -_./ or twelve-plus characters, so "backups"
    // passes through it untouched. Here the row is ABOUT that bucket, so masking it is correct
    // output rather than a false positive. This is the difference the two policies encode.
    const { rows } = redactPrioritiesForDelivery([
      row({ title: "Bucket backups is public", resources: ["aws:s3:bucket:backups"] }),
    ]);
    expect(rows[0]!.title).toBe(`Bucket ${HIDDEN} is public`);
  });

  it("leaves an identifier shorter than four characters alone", () => {
    // Below four an id is indistinguishable from an abbreviation and masking it makes the row
    // unreadable.
    const { rows, redactions } = redactPrioritiesForDelivery([
      row({ title: "EC2 instances are idle", resources: ["aws:s3:bucket:ec2"] }),
    ]);
    expect(rows[0]!.title).toBe("EC2 instances are idle");
    expect(redactions).toBe(0);
  });

  it("masks a four-character identifier (the floor)", () => {
    // MIN_TOKEN_LENGTH = 4, so exactly 4 chars is the boundary. This test pins it at exactly 4,
    // paired with the 3-char test above: any regression raising the floor to 5+ silently passes
    // the 3-char test and must fail this one.
    const { rows, redactions } = redactPrioritiesForDelivery([
      row({ title: "Bucket logs is public", resources: ["aws:s3:bucket:logs"] }),
    ]);
    expect(rows[0]!.title).toBe(`Bucket ${HIDDEN} is public`);
    expect(redactions).toBe(1);
  });

  it("masks overlapping resource identifiers by merging spans", () => {
    // Cross-resource overlap: a priority row can name both app-prod (ec2 instance) and prod-eu
    // (RDS instance). When they overlap in the text ("app-prod-eu"), span merging detects the
    // overlap and merges them into a single span, masking the entire region. The old sequential
    // loop would search for prod-eu in the modified text after app-prod was replaced, failing
    // to find it. Span merging correctly finds both in the original and merges them.
    const { rows, redactions } = redactPrioritiesForDelivery([
      row({
        title: "Migrate app-prod-eu to a new region",
        resources: ["aws:ec2:instance:app-prod", "aws:rds:instance:prod-eu"],
      }),
    ]);
    expect(rows[0]!.title).toBe("Migrate [hidden] to a new region");
    expect(redactions).toBe(1);
  });

  it("masks two non-overlapping resource ids on one row", () => {
    const { rows, redactions } = redactPrioritiesForDelivery([
      row({
        title: "Instances i-12345 and i-67890 are idle",
        resources: ["aws:ec2:instance:i-12345", "aws:ec2:instance:i-67890"],
      }),
    ]);
    expect(rows[0]!.title).toBe("Instances [hidden] and [hidden] are idle");
    expect(redactions).toBe(1);
  });

  it("merges strict-substring id overlap into a single span", () => {
    // An EKS cluster prod-eks vs prod-eks-01: the shorter one is a substring of the
    // longer. Span merging detects the overlap and merges them into a single span
    // covering both.
    const { rows, redactions } = redactPrioritiesForDelivery([
      row({
        title: "Cluster prod-eks-01 is old",
        resources: ["aws:eks:cluster:prod-eks", "aws:eks:cluster:prod-eks-01"],
      }),
    ]);
    expect(rows[0]!.title).toBe(`Cluster ${HIDDEN} is old`);
    expect(redactions).toBe(1);
  });

  it("does NOT mask another priority's resource", () => {
    // Per-priority on purpose: the substituted title comes from the lead candidate of the row
    // it sits in, so widening the token set raises over-redaction on every row for a case that
    // does not occur.
    const { rows, redactions } = redactPrioritiesForDelivery([
      row({ title: "Cluster prod-eks-01 is old", resources: ["aws:eks:cluster:prod-eks-01"] }),
      row({ rank: 2, title: "Mentions prod-eks-01 too", resources: ["aws:s3:bucket:other-one"] }),
    ]);
    expect(rows[0]!.title).toBe(`Cluster ${HIDDEN} is old`);
    expect(rows[1]!.title).toBe("Mentions prod-eks-01 too");
    expect(redactions).toBe(1);
  });

  it("returns rows untouched, and a zero count, when nothing matches", () => {
    const input = [row({ title: "Nothing to see", resources: ["aws:eks:cluster:prod-eks-01"] })];
    const { rows, redactions } = redactPrioritiesForDelivery(input);
    expect(rows[0]).toBe(input[0]); // same object, not a copy
    expect(redactions).toBe(0);
  });

  it("handles a priority with no resources at all", () => {
    const { rows, redactions } = redactPrioritiesForDelivery([row({ resources: [] })]);
    expect(rows[0]!.title).toBe("A finding");
    expect(redactions).toBe(0);
  });

  it("keeps every other field of the row intact", () => {
    const { rows } = redactPrioritiesForDelivery([
      row({
        rank: 3,
        title: "Cluster prod-eks-01",
        severity: "critical",
        findingIds: ["a", "b"],
        impactUsd: 42,
        resources: ["aws:eks:cluster:prod-eks-01"],
      }),
    ]);
    expect(rows[0]).toMatchObject({
      rank: 3,
      severity: "critical",
      findingIds: ["a", "b"],
      impactUsd: 42,
      agentId: "sunset-scanner",
    });
  });
});
