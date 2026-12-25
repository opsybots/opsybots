// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { SUPPORT_DOCS_URL, SUPPORT_EMAIL } from "@/lib/support/links";

const { default: SupportPage } = await import("./page");

// Customer-edition spec 4.8: no support inbox to file into, so a static page with two
// user-initiated links.
describe("/support", () => {
  it("links to the documentation and the support address", () => {
    const html = renderToStaticMarkup(SupportPage());
    expect(html).toContain(`href="${SUPPORT_DOCS_URL}"`);
    expect(html).toContain(`href="mailto:${SUPPORT_EMAIL}"`);
  });
});
