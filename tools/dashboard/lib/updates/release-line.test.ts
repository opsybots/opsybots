// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { GENERATED_DEFAULT_ARTIFACT_VERSION } from "@/lib/agents.generated";
import { RELEASE_LINE } from "./release-line";
import { lineOf, parseRelease } from "@/lib/install/versions";

// Customer-edition release engineering spec 4.1: only release commits change RELEASE_LINE, and the
// product version (agents.manifest.json artifactVersion, compiled in through make sync-agents) must
// carry the same line. A commit that moves one without the other fails here, long before the release
// workflow's preflight would refuse it (R3).
describe("RELEASE_LINE", () => {
  it("is the line of the product version this build carries", () => {
    expect(RELEASE_LINE.line).toBe(lineOf(parseRelease(GENERATED_DEFAULT_ARTIFACT_VERSION)!));
  });
});
