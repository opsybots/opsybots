// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { DisplayName, avatarInitial } from "./display-name";

describe("DisplayName", () => {
  it("accepts an ordinary name", () => {
    expect(DisplayName.parse("Jane Doe")).toBe("Jane Doe");
  });

  it("trims surrounding whitespace", () => {
    expect(DisplayName.parse("  Jane  ")).toBe("Jane");
  });

  it("rejects empty and whitespace-only", () => {
    expect(DisplayName.safeParse("").success).toBe(false);
    expect(DisplayName.safeParse("   ").success).toBe(false);
  });

  it("accepts exactly 80 characters and rejects 81", () => {
    expect(DisplayName.safeParse("a".repeat(80)).success).toBe(true);
    expect(DisplayName.safeParse("a".repeat(81)).success).toBe(false);
  });
});

describe("avatarInitial", () => {
  it("takes the first letter of a display name", () => {
    expect(avatarInitial("Jane Doe")).toBe("J");
  });

  it("takes the first letter of an email, which is the fallback label", () => {
    expect(avatarInitial("jane@example.com")).toBe("J");
  });

  it("ignores leading whitespace rather than rendering a blank circle", () => {
    expect(avatarInitial("   ada")).toBe("A");
  });

  // "..."[0] would return a lone surrogate here, which renders as a replacement glyph.
  it("keeps an astral first character whole", () => {
    expect(avatarInitial("😀 team")).toBe("😀");
  });

  it("falls back rather than throwing on an empty or whitespace-only label", () => {
    expect(avatarInitial("")).toBe("?");
    expect(avatarInitial("   ")).toBe("?");
  });
});
