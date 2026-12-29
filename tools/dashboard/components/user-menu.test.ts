// SPDX-License-Identifier: Apache-2.0
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, it, expect, vi } from "vitest";

vi.mock("next/navigation", () => ({ usePathname: () => "/findings" }));

import { UserMenuPanel } from "./user-menu";

const render = (label: string | null, email: string | null) =>
  renderToStaticMarkup(createElement(UserMenuPanel, { label, email }));

describe("UserMenuPanel", () => {
  // The menu is the only place Sign out is, so a name that cannot be read must not take it away.
  it("keeps Sign out, a plain form POST, when the name could not be read", () => {
    const html = render(null, null);
    expect(html).toMatch(/<form action="[^"]*\/api\/auth\/signout" method="post">/);
    expect(html).toContain("Sign out");
    expect(html).toContain('aria-label="Profile and sign out"');
  });

  it("opens with the browser's own popover, so it needs no script", () => {
    const html = render("Dana Whitfield", "dana@example.com");
    const target = /popovertarget="([^"]+)"/i.exec(html)?.[1];
    expect(target).toBeTruthy();
    expect(html).toMatch(new RegExp(`id="${target}" popover="auto"`));
  });

  it("shows the email under a name, and only once when it stands in for one", () => {
    expect(render("Dana Whitfield", "dana@example.com")).toContain(">dana@example.com</div>");
    expect(render("dana@example.com", "dana@example.com").match(/>dana@example\.com<\/div>/g)).toHaveLength(1);
  });
});
