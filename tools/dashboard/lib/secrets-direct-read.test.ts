// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * THE SECRET IS READ ONLY THROUGH lib/secrets.ts (serverless Phase 3, spec 5.4 item 1).
 *
 * A direct `process.env.COGNITO_CLIENT_SECRET` read is the dangerous kind of bug: it works in local
 * development, where the value is injected, and fails only on the web Lambda, which receives
 * `COGNITO_CLIENT_SECRET_ARN` instead. No other test notices, because every test
 * environment sets the value. This scan catches the common spellings of that bug below; it is a
 * pattern match, not a general guarantee that every possible direct read is caught (see the blind
 * spots at the end).
 *
 * Two shapes are matched, over each file's whole text so a read split across a line break is still
 * found:
 *   - a property read of the literal name on anything called `env`, including one split across a
 *     line break right after `env`: `process.env.X`, `process.env["X"]`, `env?.X`, `env?.["X"]`,
 *     `deps.env.X`, `process.env\n  .X`;
 *   - a destructuring assignment from anything called `env` that names it, including a renamed,
 *     multi-line, or typed one: `const { X } = process.env`, `const { X: renamed } = env`,
 *     `function f({ X }: Env = process.env)` (the codebase's injectable-env parameter idiom).
 * It cannot see a read through a variable key (`env[name]`), so keep the name out of any loop
 * over environment variable names.
 *
 * Known blind spots, NOT caught: a read through an alias of process.env (`const e = process.env;
 * e.X`), bracket access to `process` itself (`process["env"].X`), and a destructured parameter with
 * NO default (`function f({ X }: Env) {}`), since every shape above requires `= ... env` after the
 * closing brace.
 */

const ROOT = dirname(dirname(fileURLToPath(import.meta.url))); // tools/dashboard
const SCAN_DIRS = ["app", "components", "lib", "scripts"];
const ALLOWED = new Set([
  // The accessor itself.
  "lib/secrets.ts",
]);
const NAMES = "COGNITO_CLIENT_SECRET";
const PATTERNS = [
  // env.X, env["X"], env?.X, env?.["X"], and any of those with a line break right after `env`
  new RegExp(String.raw`\benv\s*(?:\?\.\[|\?\.|\.|\[)\s*["'\`]?(?:${NAMES})\b`, "g"),
  // const { X } = process.env, const { X: renamed, ...rest } = env, and a typed destructuring
  // parameter default such as ({ X }: Env = process.env)
  new RegExp(String.raw`\{[^{}]*\b(?:${NAMES})\b[^{}]*\}\s*(?::[^=;]*)?=\s*(?:[\w$]+\??\.)*env\b`, "g"),
];

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === ".next") continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) sourceFiles(full, out);
    else if (/\.(ts|tsx)$/.test(name) && !/\.test\.tsx?$/.test(name)) out.push(full);
  }
  return out;
}

/** The dashboard root's own files only, non-recursive: proxy.ts, instrumentation.ts, next.config.ts. */
function rootSourceFiles(): string[] {
  return readdirSync(ROOT)
    .map((name) => join(ROOT, name))
    .filter((full) => !statSync(full).isDirectory() && /\.(ts|tsx)$/.test(full) && !/\.test\.tsx?$/.test(full));
}

function scanned(): string[] {
  return [...SCAN_DIRS.flatMap((d) => sourceFiles(join(ROOT, d))), ...rootSourceFiles()].map((f) =>
    relative(ROOT, f).split(sep).join("/"),
  );
}

/** 1-based line numbers of every direct read in `text`. */
function directReads(text: string): number[] {
  return PATTERNS.flatMap((re) => [...text.matchAll(re)].map((m) => text.slice(0, m.index).split("\n").length));
}

describe("direct reads of the secret", () => {
  it("catches every spelling it claims to", () => {
    expect(directReads("process.env.COGNITO_CLIENT_SECRET")).toEqual([1]);
    expect(directReads('process.env["COGNITO_CLIENT_SECRET"]')).toEqual([1]);
    expect(directReads("deps.env.COGNITO_CLIENT_SECRET")).toEqual([1]);
    expect(directReads("env?.COGNITO_CLIENT_SECRET")).toEqual([1]);
    expect(directReads('process.env?.["COGNITO_CLIENT_SECRET"]')).toEqual([1]);
    expect(directReads("const { COGNITO_CLIENT_SECRET } = process.env;")).toEqual([1]);
    expect(directReads("const {\n  APP_BASE_URL,\n  COGNITO_CLIENT_SECRET: secret,\n} = process.env;")).toEqual([1]);
    // A read split across a line break right after `env` (not inside a destructure).
    expect(directReads("process.env\n  .COGNITO_CLIENT_SECRET")).toEqual([1]);
    // The codebase's injectable-env parameter idiom: a typed destructure default.
    expect(
      directReads("function f({ COGNITO_CLIENT_SECRET }: NodeJS.ProcessEnv = process.env) {}"),
    ).toEqual([1]);
  });

  it("does not flag the ARN variables, the accessor, or an object literal that merely names them", () => {
    expect(directReads("process.env.COGNITO_CLIENT_SECRET_ARN")).toEqual([]);
    expect(directReads("const { COGNITO_CLIENT_SECRET_ARN } = process.env;")).toEqual([]);
    expect(directReads('getSecret("COGNITO_CLIENT_SECRET")')).toEqual([]);
    expect(directReads('const cfg = { COGNITO_CLIENT_SECRET: "value" };')).toEqual([]);
  });

  it("scans the real tree, including the accessor and a caller of it", () => {
    const files = scanned();
    expect(files.length).toBeGreaterThan(400);
    expect(files).toContain("lib/auth/cognito.ts");
    expect(files).toContain("lib/secrets.ts");
    expect(files).toContain("proxy.ts");
  });

  it("finds none outside lib/secrets.ts", () => {
    const offenders: string[] = [];
    for (const file of scanned()) {
      if (ALLOWED.has(file)) continue;
      for (const line of directReads(readFileSync(join(ROOT, file), "utf8"))) offenders.push(`${file}:${line}`);
    }
    expect(offenders).toEqual([]);
  });
});
