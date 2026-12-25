// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { serializePath } from "./serialize-path";

describe("serializePath", () => {
  it("keeps a path that starts with // a path, never an authority", () => {
    expect(serializePath("//evil.example/app/fleet")).toBe("//evil.example/app/fleet");
  });

  it("keeps existing escapes as they are", () => {
    expect(serializePath("/app/a%2Fb/%25/c%20d/%C3%A9")).toBe("/app/a%2Fb/%25/c%20d/%C3%A9");
  });

  it("resolves dot segments", () => {
    expect(serializePath("/app/x/./y/../z")).toBe("/app/x/z");
  });

  it.each(["%2e%2e", "%2E%2E", "%2e%2E", ".%2e", "%2e.", "%2E."])(
    "resolves the percent-encoded dot segment %s",
    (dots) => {
      expect(serializePath(`/login/${dots}/fleet`)).toBe("/fleet");
      expect(serializePath(`/login/%2e/x/${dots}/fleet`)).toBe("/login/fleet");
    },
  );

  it("turns a backslash into a slash, so it separates segments", () => {
    expect(serializePath("/login\\..\\fleet")).toBe("/fleet");
  });

  it("percent-encodes what WHATWG encodes: spaces, quotes, angle brackets and non-ASCII", () => {
    expect(serializePath('/a b/"<>/é')).toBe("/a%20b/%22%3C%3E/%C3%A9");
  });

  it("ends the path at a literal ? or #, so neither can become a query or a fragment", () => {
    expect(serializePath("/fleet?x=1")).toBe("/fleet");
    expect(serializePath("/fleet#x")).toBe("/fleet");
    expect(serializePath("/fleet%3Fx")).toBe("/fleet%3Fx");
  });

  it("stops at the root", () => {
    expect(serializePath("/%2e%2e/%2e%2e/fleet")).toBe("/fleet");
  });

  it("adds the leading slash a path without one lacks", () => {
    expect(serializePath("fleet")).toBe("/fleet");
  });
});
