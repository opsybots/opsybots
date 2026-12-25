// SPDX-License-Identifier: Apache-2.0
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it, expect } from "vitest";
import { DASHBOARD_ROOT } from "@/test/source-scan";

/**
 * opennext/'s rules (customer-edition C spec 4.7). These modules run in the OpenNext layer, before
 * Next, compiled by OpenNext's own esbuild: no Next module can load there and no "@/" alias is
 * guaranteed, so they stay independent of app code: no call of basePath or appPath. The only things
 * they may take from the app are two constants, CLIENT_IP_HEADER and API_GATEWAY_BASE_PATH, by
 * relative path, and the only sibling the converter may take is serialize-path.ts, which imports
 * nothing.
 *
 * The serializer takes nothing from the front door module at all.
 */
const DIR = join(DASHBOARD_ROOT, "opennext");
// macOS writes .DS_Store into any folder Finder has opened; it is not a file anyone can import.
const entries = readdirSync(DIR).filter((f) => !f.endsWith(".test.ts") && f !== ".DS_Store");
const modules = entries.filter((f) => f.endsWith(".ts"));

// A static import or an export-from, with any clause between the keyword and "from".
const FROM_RE = /^\s*(?:import|export)\b[^'"`;]*?\bfrom\s*["']([^"']+)["']/gm;
// import "x";
const SIDE_EFFECT_RE = /^\s*import\s*["']([^"']+)["']/gm;
// import("x") and require("x"), with any of the three quote characters.
const CALL_RE = /\b(?:import|require)\s*\(\s*(["'`])(.+?)\1\s*\)/g;

/** Every module specifier the source loads, whichever way it asks for it. */
function importsOf(src: string): string[] {
  const out: string[] = [];
  for (const re of [FROM_RE, SIDE_EFFECT_RE]) {
    for (const m of src.matchAll(re)) out.push(m[1]!);
  }
  for (const m of src.matchAll(CALL_RE)) out.push(m[2]!);
  return out;
}

const ALLOWED = (spec: string) =>
  spec.startsWith("node:") ||
  spec.startsWith("@opennextjs/aws/") ||
  spec === "../lib/front-door" ||
  spec === "./serialize-path";

/** The specifiers outside node:*, @opennextjs/aws/*, ../lib/front-door and ./serialize-path. */
function disallowedImports(src: string): string[] {
  return importsOf(src).filter((s) => !ALLOWED(s));
}

// Any quoted mention of the front door module, in any quote style and any statement shape.
const FRONT_DOOR_MENTION_RE = /["'`]\.\.\/lib\/front-door["'`]/g;
// The one shape that may name it: import { A, B } from "../lib/front-door";
const FRONT_DOOR_NAMED_IMPORT_RE = /^\s*import\s*\{([^}]*)\}\s*from\s*["']\.\.\/lib\/front-door["']/gm;
const FRONT_DOOR_CONSTANTS = ["API_GATEWAY_BASE_PATH", "CLIENT_IP_HEADER"];

/**
 * What is wrong with how the source uses ../lib/front-door. Every mention must be a braced named
 * import, so a namespace import, a default import, an export-from, a dynamic import or a require
 * all count, and every name that import takes must be one of the two constants (an alias such as
 * "basePath as b" is a different string, so it fails).
 */
function frontDoorViolations(src: string): string[] {
  const problems: string[] = [];
  const mentions = [...src.matchAll(FRONT_DOOR_MENTION_RE)].length;
  const named = [...src.matchAll(FRONT_DOOR_NAMED_IMPORT_RE)];
  if (mentions !== named.length) {
    problems.push(`${mentions} mention(s) of ../lib/front-door, ${named.length} braced named import(s)`);
  }
  for (const m of named) {
    for (const name of m[1]!.split(",").map((s) => s.trim()).filter(Boolean)) {
      if (!FRONT_DOOR_CONSTANTS.includes(name)) problems.push(`takes "${name}", not a constant`);
    }
  }
  return problems;
}

/** Every call of basePath or appPath, including a spaced or optional-chained one. */
function forbiddenCalls(src: string): string[] {
  return [...src.matchAll(/\b(?:basePath|appPath)\s*(?:\?\.\s*)?\(/g)].map((m) => m[0]);
}

describe("opennext/ import boundary", () => {
  it("holds the converter, the wrapper and the serializer, and nothing else but their tests", () => {
    // No .js or .mjs file and no subdirectory: the scan below reads only the .ts files here.
    expect([...entries].sort()).toEqual([
      "apigw-converter.ts",
      "apigw-streaming-wrapper.ts",
      "serialize-path.ts",
    ]);
  });

  it.each(modules)("%s imports only node:*, @opennextjs/aws/*, ../lib/front-door and ./serialize-path", (file) => {
    expect(disallowedImports(readFileSync(join(DIR, file), "utf8"))).toEqual([]);
  });

  it.each(modules)("%s takes only constants from lib/front-door", (file) => {
    expect(frontDoorViolations(readFileSync(join(DIR, file), "utf8"))).toEqual([]);
  });

  it.each(modules)("%s never calls basePath or appPath", (file) => {
    expect(forbiddenCalls(readFileSync(join(DIR, file), "utf8"))).toEqual([]);
  });

  it.each(["serialize-path.ts"])("%s never names the front door module", (file) => {
    // A fresh, non-global copy: a /g regexp carries lastIndex from one test() to the next.
    expect(readFileSync(join(DIR, file), "utf8")).not.toMatch(new RegExp(FRONT_DOOR_MENTION_RE.source));
  });
});

describe("the boundary checks themselves", () => {
  // The front door module may be named only by a braced import of the two constants.
  it.each([
    { name: "a namespace import", src: 'import * as fd from "../lib/front-door";' },
    { name: "a default import", src: 'import fd from "../lib/front-door";' },
    {
      name: "a default import beside a named one",
      src: 'import fd, { CLIENT_IP_HEADER } from "../lib/front-door";',
    },
    {
      name: "a second import that takes basePath",
      src: 'import { CLIENT_IP_HEADER } from "../lib/front-door";\nimport { basePath } from "../lib/front-door";',
    },
    { name: "an export-from", src: 'export { appPath } from "../lib/front-door";' },
    { name: "a dynamic import", src: 'const m = await import("../lib/front-door");' },
    { name: "an aliased name", src: 'import { basePath as b } from "../lib/front-door";' },
  ])("frontDoorViolations rejects $name", ({ src }) => {
    expect(frontDoorViolations(src)).not.toEqual([]);
  });

  it.each([
    { name: "a Next module", src: 'import { headers } from "next/headers";' },
    { name: "an @/ alias", src: 'import x from "@/lib/app-url";' },
    { name: "a require of an app module", src: 'const y = require("../lib/edition");' },
    { name: "a template-literal dynamic import", src: "const z = await import(`next/headers`);" },
    { name: "a sibling module other than the serializer", src: 'import { serializePath } from "./apigw-converter";' },
  ])("disallowedImports rejects $name", ({ src }) => {
    expect(disallowedImports(src)).not.toEqual([]);
  });

  it.each([
    { name: "an optional-chained call", src: "fd.appPath?.();" },
    { name: "a call with a space before the parenthesis", src: "basePath ()" },
  ])("forbiddenCalls rejects $name", ({ src }) => {
    expect(forbiddenCalls(src)).not.toEqual([]);
  });

  it.each([
    {
      name: "the two constants from the front door",
      src: 'import { API_GATEWAY_BASE_PATH, CLIENT_IP_HEADER } from "../lib/front-door";',
    },
    {
      name: "node and OpenNext imports",
      src: 'import { isIP } from "node:net";\nimport v1 from "@opennextjs/aws/overrides/converters/aws-apigw-v1.js";',
    },
    { name: "the shared serializer", src: 'import { serializePath } from "./serialize-path";' },
  ])("all three checks accept $name", ({ src }) => {
    expect(disallowedImports(src)).toEqual([]);
    expect(frontDoorViolations(src)).toEqual([]);
    expect(forbiddenCalls(src)).toEqual([]);
  });
});
