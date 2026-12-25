// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { describe, it, expect } from "vitest";

const css = readFileSync(new URL("./globals.css", import.meta.url), "utf8");

const THEMES = [
  ["light", ":root"],
  ["dark", ".dark"],
] as const;
const TEXT = ["--fg", "--fg-muted", "--fg-faint"];
const GROUNDS = ["--canvas", "--surface", "--surface-2"];

/** The "r g b" channels a theme's block declares for a token. */
function channels(selector: string, token: string): number[] {
  const start = css.indexOf(`\n${selector} {`);
  const block = start < 0 ? "" : css.slice(start, css.indexOf("\n}", start));
  const found = block.match(new RegExp(`\\s${token}:\\s*(\\d+) (\\d+) (\\d+);`));
  if (!found) throw new Error(`app/globals.css: no "${token}: r g b;" in the "${selector}" block`);
  return found.slice(1).map(Number);
}

// WCAG 2 relative luminance and contrast ratio.
function luminance(rgb: number[]): number {
  const [r, g, b] = rgb.map((c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

function contrast(a: number[], b: number[]): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
}

describe.each(THEMES)("text contrast in the %s theme", (_, selector) => {
  it.each(TEXT.flatMap((text) => GROUNDS.map((ground) => [text, ground] as const)))(
    "%s on %s passes 4.5:1",
    (text, ground) => {
      expect(contrast(channels(selector, text), channels(selector, ground))).toBeGreaterThanOrEqual(
        4.5,
      );
    },
  );
});
