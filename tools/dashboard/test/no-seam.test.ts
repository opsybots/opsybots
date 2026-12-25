// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

// The @seam/* aliases joined two editions of the dashboard. There is one now (customer-edition G spec
// 4.4) and they are inlined; this keeps them from coming back, in code or in the docs.
const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SELF = fileURLToPath(import.meta.url); // this file names the pattern it looks for
const SKIP = new Set(["node_modules", ".next", ".open-next", "coverage"]);
const CHECKED = /\.(ts|tsx|mts|cts|js|mjs|json|md)$/;
const SEAM = /@seam\/|lib\/seam/;

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    if (SKIP.has(name)) return [];
    const path = join(dir, name);
    const stat = lstatSync(path);
    if (stat.isSymbolicLink()) return []; // a dangling link (the dev sandbox's .env.local) is not a file to read
    if (stat.isDirectory()) return files(path);
    return CHECKED.test(name) ? [path] : [];
  });
}

describe("the seam is gone", () => {
  it("no file names an @seam alias or lib/seam", () => {
    const offenders = files(ROOT)
      .filter((path) => path !== SELF && SEAM.test(readFileSync(path, "utf8")))
      .map((path) => relative(ROOT, path));
    expect(offenders).toEqual([]);
  });

  it("tsconfig.json maps only the @ alias", () => {
    const tsconfig = JSON.parse(readFileSync(join(ROOT, "tsconfig.json"), "utf8"));
    expect(Object.keys(tsconfig.compilerOptions.paths)).toEqual(["@/*"]);
  });
});
