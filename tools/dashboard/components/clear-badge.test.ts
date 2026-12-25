// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { ClearBadge } from "./clear-badge";

describe("ClearBadge", () => {
  it("renders a filled disc in the healthy colour", () => {
    const html = renderToStaticMarkup(createElement(ClearBadge, {}));
    expect(html).toContain("<svg");
    expect(html).toContain("status-healthy");
  });

  /** It replaces a number, so a screen reader has to be told what the number would have said. */
  it("is labelled for assistive technology", () => {
    const html = renderToStaticMarkup(createElement(ClearBadge, {}));
    expect(html).toContain("Nothing critical or high");
  });
});
