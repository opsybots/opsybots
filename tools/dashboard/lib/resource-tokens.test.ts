// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { bareResourceId, containsToken, replaceTokens } from "./resource-tokens";

describe("bareResourceId", () => {
  it("takes the segment after the LAST colon, not the first", () => {
    // Production strings are aws:<service>:<kind>:<id>, four segments, because Resource.type
    // is itself three. Splitting on the first colon yields "ec2:instance:i-0abc" and never the
    // bare id, which made an earlier resource rule a verified no-op.
    expect(bareResourceId("aws:ec2:instance:i-0abc123")).toBe("i-0abc123");
  });

  it("returns the whole string when there is no colon", () => {
    expect(bareResourceId("prod-eks-01")).toBe("prod-eks-01");
  });

  it("returns an empty string for a trailing colon rather than throwing", () => {
    expect(bareResourceId("aws:s3:bucket:")).toBe("");
  });
});

describe("containsToken", () => {
  it("matches a token surrounded by non-alphanumeric characters", () => {
    expect(containsToken("EKS cluster prod-eks-01 is old", "prod-eks-01")).toBe(true);
  });

  it("matches a token at the very start and the very end", () => {
    expect(containsToken("prod-eks-01 is old", "prod-eks-01")).toBe(true);
    expect(containsToken("the cluster prod-eks-01", "prod-eks-01")).toBe(true);
  });

  it("is case insensitive on the text", () => {
    expect(containsToken("Cluster PROD-EKS-01 here", "prod-eks-01")).toBe(true);
  });

  it("does NOT match a token embedded inside a longer word", () => {
    // The boundary check is the whole point: without it a bucket named "logs" redacts
    // "logscape" and every other word containing it.
    expect(containsToken("logscape is fine", "logs")).toBe(false);
    expect(containsToken("mylogs is fine", "logs")).toBe(false);
  });

  it("still finds a later legitimate occurrence after an embedded one", () => {
    expect(containsToken("mylogs and then logs alone", "logs")).toBe(true);
  });

  it("returns false when absent", () => {
    expect(containsToken("nothing here", "prod-eks-01")).toBe(false);
  });
});

describe("replaceTokens", () => {
  it("behaves identically to a single-token replace: every occurrence, case and surroundings preserved", () => {
    // Coverage for what used to be the dedicated replaceToken function, now deleted: a
    // single-element tokens array must still replace every boundary-respecting occurrence,
    // leave an embedded occurrence alone, and preserve the original case of the surrounding text.
    expect(replaceTokens("logs then logs", ["logs"], "[hidden]")).toBe("[hidden] then [hidden]");
    expect(replaceTokens("EKS cluster Prod-EKS-01 on 1.28", ["prod-eks-01"], "[hidden]")).toBe(
      "EKS cluster [hidden] on 1.28",
    );
    expect(replaceTokens("mylogs and logs", ["logs"], "[hidden]")).toBe("mylogs and [hidden]");
  });

  it("masks the exact app-prod / prod-eu overlap case by merging spans", () => {
    // The classic cross-resource overlap: rowFromGroup produces resources for a whole
    // priority's candidates, so a row can cite both aws:ec2:instance:app-prod and
    // aws:rds:instance:prod-eu. A sequential per-token loop masks app-prod then searches
    // for prod-eu on the already-modified text, failing to find it. Span merging finds
    // both tokens in the original text, detects the overlap, and merges them into a single
    // span covering both, so the entire region is replaced.
    const result = replaceTokens("Migrate app-prod-eu to a new region", ["app-prod", "prod-eu"], "[hidden]");
    expect(result).toBe("Migrate [hidden] to a new region");
  });

  it("merges tokens that overlap completely", () => {
    // app-prod (8 chars) and prod (4 chars) both found, overlapping. Merging creates
    // a single span covering both.
    const result = replaceTokens("Cluster app-prod is failing", ["app-prod", "prod"], "[hidden]");
    expect(result).toBe("Cluster [hidden] is failing");
  });

  it("masks two non-overlapping ids on one row", () => {
    const result = replaceTokens(
      "Instances i-12345 and i-67890 are idle",
      ["i-12345", "i-67890"],
      "[hidden]",
    );
    expect(result).toBe("Instances [hidden] and [hidden] are idle");
  });

  it("merges overlapping tokens into a single span", () => {
    // "prod" is a PREFIX of "prod-eks", so both tokens match at the same start position inside
    // "prod-eks-01" and their spans overlap. Merging replaces the whole overlapped span once,
    // instead of replacing "prod-eks" first and then searching for "prod" inside text that is
    // already "[hidden]". The trailing "-01" survives here not because any token escaped
    // replacement, but because "prod-eks-01" was never one of the tokens passed in; only "prod"
    // and "prod-eks" were, and both are fully covered by the [hidden] they produced.
    const result = replaceTokens("Cluster prod-eks-01 uses prod framework", ["prod", "prod-eks"], "[hidden]");
    expect(result).toBe("Cluster [hidden]-01 uses [hidden] framework");
  });

  it("masks multiple occurrences of the same token", () => {
    const result = replaceTokens("logs and then logs again", ["logs"], "[hidden]");
    expect(result).toBe("[hidden] and then [hidden] again");
  });

  it("is a no-op when tokens is empty", () => {
    expect(replaceTokens("keep this", [], "[hidden]")).toBe("keep this");
  });

  it("is a no-op when no tokens are found", () => {
    expect(replaceTokens("nothing here", ["prod-eks"], "[hidden]")).toBe("nothing here");
  });
});
