// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, expect, it, vi } from "vitest";
import { safeNext } from "@/lib/auth/safe-next";
import { findingLink } from "./links";

afterEach(() => vi.unstubAllEnvs());

describe("findingLink", () => {
  it("encodes both values with URLSearchParams", () => {
    vi.stubEnv("APP_BASE_URL", "");
    expect(findingLink("111122223333", "a b&c")).toBe(
      "/api/findings/open?account=111122223333&finding=a+b%26c",
    );
  });

  it("carries /app and the host when APP_BASE_URL is set", () => {
    vi.stubEnv("APP_BASE_URL", "https://dash.example.com/app");
    expect(findingLink("111122223333", "f1")).toBe(
      "https://dash.example.com/app/api/findings/open?account=111122223333&finding=f1",
    );
  });

  it("survives a sign-in: safeNext returns its path and query unchanged", () => {
    vi.stubEnv("APP_BASE_URL", "");
    const link = findingLink("111122223333", "a b&c");
    expect(safeNext(link)).toBe(link);
  });
});
