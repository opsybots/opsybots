// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { PracticesUnavailable } from "./practices-unavailable";

describe("PracticesUnavailable", () => {
  it("names both versions when the fleet agrees on one", () => {
    const html = renderToStaticMarkup(
      createElement(PracticesUnavailable, {
        behind: { current: "v0.31.0", latest: "v0.32.0" },
      }),
    );
    expect(html).toContain("v0.31.0");
    expect(html).toContain("v0.32.0");
  });

  it("stays accurate when the fleet spans several versions", () => {
    const html = renderToStaticMarkup(
      createElement(PracticesUnavailable, {
        behind: { current: null, latest: "v0.32.0" },
      }),
    );
    expect(html).toContain("v0.32.0");
    expect(html).not.toContain("null");
  });

  it("still explains itself when no agent is known to be behind", () => {
    const html = renderToStaticMarkup(createElement(PracticesUnavailable, { behind: null }));
    expect(html).toMatch(/best-practice status/i);
  });

  it("uses no em dashes", () => {
    const html = renderToStaticMarkup(createElement(PracticesUnavailable, { behind: null }));
    expect(html).not.toContain("\u2014");
  });
});
