// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * NO PAGE GENERATES A WEEKLY BRIEF (the reports read-only and Regenerate spec, 4.1).
 *
 * Symbol-level, not module-level, because the Overview legitimately imports loadOverviewBrief from
 * lib/brief-ensure.ts and /reports/[date] reaches lib/brief-narrative.ts's pure helpers. Two rules:
 *
 *   A. The generating symbols are imported only by a closed allowlist of background modules.
 *   B. Nothing outside the background-only trees (lib/jobs/ and scripts/) imports the prewarm, or
 *      lib/jobs/ beyond limits.ts, on ANY spelling of the specifier.
 *
 * Together they make the property hold transitively without walking the import graph: generation
 * can only be entered through those symbols, and every allowlisted importer is reachable only from
 * the jobs pass. Serverless Phase 3 sizes the web function's timeout on this. The root-level files
 * (proxy.ts, instrumentation.ts) are scanned too: proxy.ts is Next 16's auth gate, on every matched
 * request, and instrumentation.ts is onRequestError, so a generator import landing in either would
 * otherwise be invisible to this guard.
 *
 * Both rules match on a RESOLVED module path (resolveSpecifier below), not on the raw specifier
 * text. Rule B used to check only `app/`, `components/` and the dashboard root, and only matched
 * the literal specifiers `@/lib/brief-prewarm` / `@/lib/jobs/*`, which passed a new `lib/reports/`
 * helper that imports the prewarm and is then imported by a page, and passed a page importing the
 * prewarm by relative path (`../../lib/brief-prewarm`) instead of the `@/` alias. Resolving every
 * specifier to a dashboard-relative path (`@/x` -> `x`; `./x`/`../x` resolved against the
 * importer's own directory; a trailing `.ts`/`.tsx`/`/index` stripped) and matching THAT closes
 * both gaps, and rule B now applies to every scanned file except the two background-only trees
 * (`lib/jobs/` and `scripts/`), rather than only `app/`, `components/` and the root.
 */

const ROOT = dirname(dirname(fileURLToPath(import.meta.url))); // tools/dashboard
const SCAN_DIRS = ["app", "components", "lib", "scripts"];
const GENERATORS = new Set(["ensureReport", "ensureReportWithOutcome", "generateBriefNarrative", "narrativeDepsFor"]);
const GENERATOR_IMPORTERS = new Set([
  "lib/brief-ensure.ts",
  "lib/brief-prewarm.ts",
  "lib/jobs/brief-regenerate.ts",
  // The jobs pass scale harness (`pnpm bench:jobs`), which drives the prewarm's real generation
  // path with Bedrock stubbed. Only vitest.scale.config.ts loads it, and it sits under lib/jobs/,
  // so rule B already keeps every page from importing it.
  "lib/jobs/jobs-pass.scale.ts",
]);
/** The resolved module paths of brief-ensure/brief-narrative, for rule A's opaque-import check. */
const GENERATOR_MODULES = new Set(["lib/brief-ensure", "lib/brief-narrative"]);
/** Trees that may reach the prewarm / lib/jobs/ freely: the jobs pass itself and its entrypoints. */
const BACKGROUND_ONLY_PREFIXES = ["lib/jobs/", "scripts/"];

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === ".next") continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) sourceFiles(full, out);
    else if (/\.(ts|tsx)$/.test(name) && !/\.test\.tsx?$/.test(name)) out.push(full);
  }
  return out;
}

/** The dashboard root's OWN files only, non-recursive: proxy.ts, instrumentation.ts, etc. */
function rootSourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) continue;
    if (/\.(ts|tsx)$/.test(name) && !/\.test\.tsx?$/.test(name)) out.push(full);
  }
  return out;
}

interface Imports {
  /** Named, non-type imports and re-exports, as [name, specifier]. */
  named: Array<[string, string]>;
  /** Every module specifier: static, namespace, side-effect and dynamic. */
  specifiers: string[];
  /** Specifiers imported as a namespace or dynamically, where names cannot be checked. */
  opaque: string[];
}

export function importsOf(src: string): Imports {
  const named: Array<[string, string]> = [];
  const specifiers: string[] = [];
  const opaque: string[] = [];
  // Named imports and re-exports, including `import Default, { a } from "x"`.
  for (const m of src.matchAll(
    /(?:import|export)\s+(type\s+)?(?:[\w$]+\s*,\s*)?\{([^}]*)\}\s*from\s*["']([^"']+)["']/g,
  )) {
    if (m[1]) continue; // `import type { ... }` erases at compile time
    for (const part of m[2]!.split(",")) {
      const p = part.trim();
      if (!p || p.startsWith("type ")) continue;
      named.push([p.split(/\s+as\s+/)[0]!.trim(), m[3]!]);
    }
  }
  // Every `... from "x"` specifier, whatever the import form (default, named, namespace, re-export).
  for (const m of src.matchAll(/\bfrom\s*["']([^"']+)["']/g)) specifiers.push(m[1]!);
  // Side-effect imports.
  for (const m of src.matchAll(/^\s*import\s+["']([^"']+)["']/gm)) specifiers.push(m[1]!);
  // Forms whose imported NAMES cannot be checked: namespace imports, `export *`, dynamic import().
  for (const m of src.matchAll(/import\s+\*\s+as\s+[\w$]+\s+from\s*["']([^"']+)["']/g)) opaque.push(m[1]!);
  for (const m of src.matchAll(/export\s+\*\s+(?:as\s+[\w$]+\s+)?from\s*["']([^"']+)["']/g)) opaque.push(m[1]!);
  for (const m of src.matchAll(/import\(\s*["']([^"']+)["']\s*\)/g)) {
    specifiers.push(m[1]!);
    opaque.push(m[1]!);
  }
  return { named, specifiers, opaque };
}

/**
 * Resolve an import specifier to a dashboard-relative module path, so both rules match on the
 * real target module rather than on how the importer happened to spell it. `@/x` -> `x`; `./x` or
 * `../x` resolve against the IMPORTER's own directory (never the repo root); a trailing
 * `.ts`/`.tsx` extension or `/index` is stripped. A bare package specifier (neither `@/` nor
 * relative) is returned unchanged, since it can never name a dashboard module either rule cares
 * about.
 */
export function resolveSpecifier(importerRel: string, specifier: string): string {
  let resolved: string;
  if (specifier.startsWith("@/")) {
    resolved = specifier.slice(2);
  } else if (specifier.startsWith("./") || specifier.startsWith("../")) {
    resolved = join(dirname(importerRel), specifier).split(sep).join("/");
  } else {
    return specifier;
  }
  return resolved.replace(/\.tsx?$/, "").replace(/\/index$/, "");
}

const FILES = [...SCAN_DIRS.flatMap((d) => sourceFiles(join(ROOT, d))), ...rootSourceFiles(ROOT)].map((f) => ({
  rel: relative(ROOT, f).split(sep).join("/"),
  imports: importsOf(readFileSync(f, "utf8")),
}));

describe("the static guard's own parser (anti-vacuity)", () => {
  it("scans the real tree", () => {
    expect(FILES.length).toBeGreaterThan(100);
  });

  it("parses a multi-line import, skips type-only names, and keeps aliases by their source name", () => {
    const i = importsOf(`import {\n  a,\n  type B,\n  c as d,\n} from "@/x";\nimport type { E } from "@/y";`);
    expect(i.named).toEqual([["a", "@/x"], ["c", "@/x"]]);
    expect(i.specifiers).toEqual(["@/x", "@/y"]);
  });

  it("sees names beside a default import, and every opaque form", () => {
    const i = importsOf(
      `import D, { ensureReport } from "@/z";\nimport * as NS from "./brief-ensure";\nexport * from "../lib/brief-narrative";\nconst m = await import("@/lib/brief-ensure");`,
    );
    expect(i.named).toContainEqual(["ensureReport", "@/z"]);
    expect(i.opaque).toEqual(["./brief-ensure", "../lib/brief-narrative", "@/lib/brief-ensure"]);
  });

  it("sees the Overview's legitimate brief-ensure import", () => {
    const page = FILES.find((f) => f.rel === "app/(app)/page.tsx")!;
    expect(page.imports.named).toContainEqual(["loadOverviewBrief", "@/lib/brief-ensure"]);
  });

  it("sees an allowlisted importer's generator import", () => {
    const prewarm = FILES.find((f) => f.rel === "lib/brief-prewarm.ts")!;
    // The prewarm calls ensureReportWithOutcome since #657, because it acts on `persisted`.
    expect(prewarm.imports.named.map(([n]) => n)).toContain("ensureReportWithOutcome");
  });

  it("scans the dashboard root's own files too, not just the four SCAN_DIRS", () => {
    const rels = FILES.map((f) => f.rel);
    expect(rels).toContain("proxy.ts");
    expect(rels).toContain("instrumentation.ts");
  });

  it("resolves an @/ specifier by stripping the alias prefix", () => {
    expect(resolveSpecifier("lib/foo.ts", "@/lib/brief-ensure")).toBe("lib/brief-ensure");
  });

  it("resolves a same-directory relative import from a lib module (./jobs/brief-regenerate from lib/foo.ts)", () => {
    expect(resolveSpecifier("lib/foo.ts", "./jobs/brief-regenerate")).toBe("lib/jobs/brief-regenerate");
  });

  it("resolves a multi-level relative import against the importer's OWN directory, not the repo root", () => {
    // app/(app)/x/page.tsx sits three directories deep (app, (app), x), so reaching lib/ from
    // there takes three "../" segments, exactly as many as app/(app)/reports/page.tsx needs to
    // reach lib/jobs/brief-regenerate in the mutation proof below.
    expect(resolveSpecifier("app/(app)/x/page.tsx", "../../../lib/brief-prewarm")).toBe("lib/brief-prewarm");
  });
});

describe("no page generates a weekly brief", () => {
  it("A: generating symbols are imported only by the background allowlist", () => {
    const offenders = FILES.filter((f) => !GENERATOR_IMPORTERS.has(f.rel)).flatMap((f) => [
      ...f.imports.named.filter(([n]) => GENERATORS.has(n)).map(([n, s]) => `${f.rel}: ${n} from ${s}`),
      ...f.imports.opaque
        .filter((s) => GENERATOR_MODULES.has(resolveSpecifier(f.rel, s)))
        .map((s) => `${f.rel}: namespace, export-star or dynamic import of ${s}`),
    ]);
    expect(offenders).toEqual([]);
  });

  it("B: nothing outside lib/jobs/ or scripts/ imports the prewarm, or lib/jobs/ beyond limits.ts, on any spelling of the specifier", () => {
    const offenders = FILES.filter(
      (f) => !BACKGROUND_ONLY_PREFIXES.some((prefix) => f.rel.startsWith(prefix)),
    ).flatMap((f) =>
      f.imports.specifiers
        .map((s) => ({ raw: s, resolved: resolveSpecifier(f.rel, s) }))
        .filter(
          ({ resolved }) =>
            resolved === "lib/brief-prewarm" || (resolved.startsWith("lib/jobs/") && resolved !== "lib/jobs/limits"),
        )
        .map(({ raw }) => `${f.rel}: ${raw}`),
    );
    expect(offenders).toEqual([]);
  });
});
