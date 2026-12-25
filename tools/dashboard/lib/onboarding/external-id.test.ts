// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { generateExternalId } from "./external-id";

describe("generateExternalId", () => {
  it("returns 32 lowercase hex chars (satisfies CFN MinLength 8)", () => {
    const id = generateExternalId();
    expect(id).toMatch(/^[0-9a-f]{32}$/);
    expect(id.length).toBeGreaterThanOrEqual(8);
  });

  it("is unique across calls", () => {
    const ids = new Set(Array.from({ length: 100 }, () => generateExternalId()));
    expect(ids.size).toBe(100);
  });
});
