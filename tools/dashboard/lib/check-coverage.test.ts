// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { hasUnverifiedCheck } from "./check-coverage";
import type { CheckResult } from "./schema/findings";

const check = (status: CheckResult["status"], extra: Partial<CheckResult> = {}): CheckResult => ({
  name: "c",
  status,
  findings_count: 0,
  ...extra,
});

describe("hasUnverifiedCheck", () => {
  it("is true for a run holding an error check, whether crashed or refused", () => {
    expect(hasUnverifiedCheck([{ checks: [check("pass"), check("error")] }])).toBe(true);
    expect(
      hasUnverifiedCheck([{ checks: [check("error", { unread: { "s3:GetBucketPolicy": 2 } })] }]),
    ).toBe(true);
  });

  it("is true when any one region run has it", () => {
    expect(hasUnverifiedCheck([{ checks: [check("pass")] }, { checks: [check("error")] }])).toBe(true);
  });

  it("is false for pass, fail and accepted only", () => {
    expect(
      hasUnverifiedCheck([{ checks: [check("pass"), check("fail"), check("accepted")] }]),
    ).toBe(false);
  });

  it("is false for a run that predates checks, and for no runs", () => {
    expect(hasUnverifiedCheck([{ checks: null }, {}])).toBe(false);
    expect(hasUnverifiedCheck([])).toBe(false);
  });
});
