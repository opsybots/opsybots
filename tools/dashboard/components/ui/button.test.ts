// SPDX-License-Identifier: Apache-2.0
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, it, expect } from "vitest";
import { Button } from "@/components/ui/button";

describe.each(["default", "outline", "ghost", "danger", "accent"] as const)(
  "the %s button's focus ring",
  (variant) => {
    const out = renderToStaticMarkup(createElement(Button, { variant }, "Go"));
    const classes = /class="([^"]*)"/.exec(out)![1]!.split(" ");

    it("is slate 500, or slate 400 in dark, with the gap in the card's colour", () => {
      expect(classes).toEqual(
        expect.arrayContaining([
          "focus-visible:ring-2",
          "focus-visible:ring-slate-500",
          "dark:focus-visible:ring-slate-400",
          "focus-visible:ring-offset-1",
          "focus-visible:ring-offset-surface",
          "focus-visible:outline-hidden",
        ]),
      );
    });

    it("shows for the keyboard only", () => {
      expect(classes.filter((c) => /(^|:)focus:/.test(c))).toEqual([]);
    });
  },
);
