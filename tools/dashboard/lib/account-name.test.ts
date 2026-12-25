// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { accountDisplayName } from "./account-name";

describe("accountDisplayName", () => {
  it("is the label with the account ID after it", () => {
    expect(accountDisplayName("Acme Retail", "111122223333")).toBe("Acme Retail (111122223333)");
  });
  it("is the ID alone when the label is the ID", () => {
    expect(accountDisplayName("111122223333", "111122223333")).toBe("111122223333");
  });
  it("is the ID alone when the label is blank", () => {
    expect(accountDisplayName("  ", "111122223333")).toBe("111122223333");
  });
  it("turns a line break in the label into one space", () => {
    expect(accountDisplayName("Acme\r\nRetail", "111122223333")).toBe("Acme Retail (111122223333)");
  });
  it("shortens only the label when there is a maximum length", () => {
    expect(accountDisplayName("Acme Retail", "111122223333", 26)).toBe("Acme Retail (111122223333)");
    expect(accountDisplayName("Acme Retail", "111122223333", 25)).toBe("Acme Reta… (111122223333)");
  });
  it("never leaves half an emoji", () => {
    // Two UTF-16 units each: the third would need one more than there is room for.
    expect(accountDisplayName("\u{1F680}".repeat(5), "111122223333", 21)).toBe(
      "\u{1F680}\u{1F680}… (111122223333)",
    );
  });
});
