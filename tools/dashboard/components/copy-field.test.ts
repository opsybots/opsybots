// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { CopyField } from "./copy-field";

describe("CopyField", () => {
  it("names its button after the value when given a label", () => {
    const html = renderToStaticMarkup(createElement(CopyField, { value: "v", label: "address" }));
    expect(html).toContain('aria-label="Copy address"');
  });

  it("leaves the button as it was without a label", () => {
    const html = renderToStaticMarkup(createElement(CopyField, { value: "v" }));
    expect(html).not.toContain("aria-label");
    expect(html).toContain(">Copy</button>");
  });
});
