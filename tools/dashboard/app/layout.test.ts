// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";

// app/layout.tsx's `metadata` is evaluated when the module loads. Next's metadata resolver does not
// add basePath (customer-edition C spec 4.6 C), so the icon links carry /app themselves.
async function iconUrls(): Promise<string[]> {
  const { metadata } = await import("./layout");
  const icons = metadata.icons as unknown as {
    icon: { url: string }[];
    apple: { url: string }[];
    shortcut: string[];
  };
  return [...icons.icon.map((i) => i.url), ...icons.apple.map((i) => i.url), ...icons.shortcut];
}

describe("the favicon links", () => {
  it("carry /app", async () => {
    expect(await iconUrls()).toEqual([
      "/app/brand/favicon-32.png",
      "/app/brand/favicon-192.png",
      "/app/brand/favicon-180.png",
      "/app/brand/favicon.ico",
    ]);
  });
});
