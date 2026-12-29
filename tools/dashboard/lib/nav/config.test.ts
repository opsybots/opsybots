// SPDX-License-Identifier: Apache-2.0
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, it, expect } from "vitest";
import NotFound from "@/app/not-found";
import { MONITOR_ITEMS } from "./config";
import { titleForPath } from "./title";

describe("the sidebar's pages", () => {
  // The phone menu is the same sidebar in a drawer, so this is its order too.
  it("lists them in this order", () => {
    expect(MONITOR_ITEMS.map((i) => i.label)).toEqual([
      "Dashboard",
      "Findings",
      "Best Practices",
      "Fleet",
      "Reports",
    ]);
  });

  it("gives each page the name its top bar shows", () => {
    for (const { label, href } of MONITOR_ITEMS) expect(titleForPath(href), href).toBe(label);
  });
});

describe("the home page's name", () => {
  it("is Dashboard in every breadcrumb that starts there", () => {
    const app = join(import.meta.dirname, "../../app");
    const crumbs = readdirSync(app, { recursive: true, encoding: "utf8" })
      .filter((f) => f.endsWith(".tsx"))
      .flatMap((f) => [...readFileSync(join(app, f), "utf8").matchAll(/label: "([^"]*)", href: "\/" /g)])
      .map((m) => m[1]);
    expect(crumbs.length).toBeGreaterThanOrEqual(6);
    expect(new Set(crumbs)).toEqual(new Set(["Dashboard"]));
  });

  it("is Dashboard in the way back from a page that does not exist", () => {
    expect(renderToStaticMarkup(createElement(NotFound))).toContain("Back to Dashboard</a>");
  });
});
