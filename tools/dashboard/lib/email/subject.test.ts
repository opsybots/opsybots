// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { sanitizeForSubject } from "./subject";

describe("sanitizeForSubject", () => {
  it("leaves an ordinary name untouched", () => {
    expect(sanitizeForSubject("Acme Corp")).toBe("Acme Corp");
    expect(sanitizeForSubject("Ünicode & Co. (EU)")).toBe("Ünicode & Co. (EU)");
  });

  it("collapses a CRLF rather than deleting it, so the name stays readable", () => {
    expect(sanitizeForSubject("Acme\r\nCorp")).toBe("Acme Corp");
  });

  it("collapses every C0 control character and DEL", () => {
    expect(sanitizeForSubject("a\tb")).toBe("a b");
    expect(sanitizeForSubject("a\x00b")).toBe("a b");
    expect(sanitizeForSubject("a\x7Fb")).toBe("a b");
  });

  it("collapses a RUN to one space, not one space per character", () => {
    expect(sanitizeForSubject("Acme\r\n\r\n\tCorp")).toBe("Acme Corp");
  });

  it("leaves nothing that could break a header line", () => {
    expect(sanitizeForSubject("x\r\nBcc: attacker@evil.com")).not.toMatch(/[\r\n]/);
  });
});
