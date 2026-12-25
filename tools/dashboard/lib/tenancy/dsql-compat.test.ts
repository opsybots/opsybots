// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync, existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Gate: runtime code must not use constructs Aurora DSQL rejects, except the listed holdovers
 * (serverless roadmap Phase 0, spec section 5.6).
 *
 * This is a TEXT scan, not a parser. It strips // and block comments, then matches patterns. SQL
 * assembled at runtime can escape it, and it proves nothing about runtime semantics (commit
 * conflicts, the interval arithmetic in the job lease claim); Phase 1 proves those against real DSQL.
 *
 * SQL keywords match case-insensitively on word boundaries and only in .ts files: no SQL lives in a
 * component, and Tailwind's `truncate` class would otherwise match TRUNCATE in .tsx files.
 */
const ROOT = fileURLToPath(new URL("../..", import.meta.url));

type Rule = { rule: string; re: RegExp };

const KEYWORD_RULES: Rule[] = [
  { rule: "SET LOCAL", re: /\bSET\s+LOCAL\b/gi },
  { rule: "TRUNCATE", re: /\bTRUNCATE\b/gi },
  { rule: "SAVEPOINT", re: /\bSAVEPOINT\b/gi },
  { rule: "LISTEN/NOTIFY", re: /\b(?:LISTEN|NOTIFY)\s+\w/gi },
  { rule: "CREATE TEMP", re: /\bCREATE\s+TEMP/gi },
  { rule: "SKIP LOCKED/NOWAIT", re: /\bSKIP\s+LOCKED\b|\bNOWAIT\b/gi },
  { rule: "ALTER ROLE", re: /\bALTER\s+ROLE\b/gi },
];

const CODE_RULES: Rule[] = [
  { rule: "advisory lock", re: /\bpg_(?:try_)?advisory/g },
  { rule: "set_config", re: /\bset_config\(/g },
  { rule: "current_setting", re: /\bcurrent_setting\(/g },
  { rule: "pgEnum", re: /\bpgEnum\(/g },
  { rule: ".array()", re: /\.array\(\)/g },
  { rule: "serial", re: /\b(?:big)?serial\(/g },
];

/**
 * Holdovers that may still match, each with the most matches allowed and who removes it.
 *
 * Phase 1 removed the rest: pgEnum and .array() went with the DSQL schema rewrite, SET LOCAL with the
 * audit trigger, ALTER ROLE with password authentication. One entry is left, and it never goes.
 */
const ALLOWLIST: Array<{ file: string; rule: string; max: number; owner: string; reason: string }> = [
  { file: "lib/tenancy/test/db.ts", rule: "TRUNCATE", max: 5, owner: "never", reason: "PGlite test harness only; never runs against a real database" },
];

function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"])\/\/.*$/gm, "$1");
}

function scanSource(src: string, ext: ".ts" | ".tsx"): Map<string, number> {
  const code = stripComments(src);
  const rules = ext === ".ts" ? [...KEYWORD_RULES, ...CODE_RULES] : CODE_RULES;
  const found = new Map<string, number>();
  for (const { rule, re } of rules) {
    const n = code.match(re)?.length ?? 0;
    if (n > 0) found.set(rule, n);
  }
  return found;
}

function sourceFiles(): string[] {
  const out: string[] = [];
  const walk = (rel: string) => {
    for (const entry of readdirSync(path.join(ROOT, rel), { withFileTypes: true })) {
      const child = path.posix.join(rel, entry.name);
      if (entry.isDirectory()) {
        if (entry.name !== "node_modules") walk(child);
      } else if (/\.tsx?$/.test(entry.name) && !/\.test\.tsx?$/.test(entry.name)) {
        out.push(child);
      }
    }
  };
  for (const dir of ["app", "lib", "scripts"]) walk(dir);
  for (const file of ["proxy.ts", "instrumentation.ts"]) {
    if (existsSync(path.join(ROOT, file))) out.push(file);
  }
  return out.sort();
}

/** Entries whose file no longer exists or no longer contains the construct they allow. */
function staleEntries(entries: typeof ALLOWLIST): string[] {
  return entries
    .filter((a) => {
      const full = path.join(ROOT, a.file);
      if (!existsSync(full)) return true;
      const ext = a.file.endsWith(".tsx") ? ".tsx" : ".ts";
      return !scanSource(readFileSync(full, "utf8"), ext).has(a.rule);
    })
    .map((a) => `${a.file}: ${a.rule}`);
}

describe("DSQL banned-constructs gate", () => {
  it("finds no DSQL-incompatible construct outside the allowlist, within each entry's max", () => {
    const violations: string[] = [];
    const seen = new Set<string>();
    for (const file of sourceFiles()) {
      const ext = file.endsWith(".tsx") ? ".tsx" : ".ts";
      for (const [rule, count] of scanSource(readFileSync(path.join(ROOT, file), "utf8"), ext)) {
        const allowed = ALLOWLIST.find((a) => a.file === file && a.rule === rule);
        if (!allowed) violations.push(`${file}: ${rule} (${count}) is not allowlisted`);
        else if (count > allowed.max) violations.push(`${file}: ${rule} has ${count}, allowlist max is ${allowed.max}`);
        else seen.add(`${file}::${rule}`);
      }
    }
    expect(violations, violations.join("\n")).toEqual([]);
  });

  it("has no stale allowlist entry: each one still matches, so fixed holdovers get removed", () => {
    expect(ALLOWLIST.length).toBeGreaterThan(0);
    const stale = staleEntries(ALLOWLIST);
    expect(stale, stale.join("\n")).toEqual([]);
  });

  it("reports an entry whose construct is gone or whose file is deleted, so the stale check is not vacuous", () => {
    // Both were real entries until Phase 1 removed the construct (schema.ts) or the file (app-role-runner.ts).
    expect(
      staleEntries([
        { file: "lib/tenancy/schema.ts", rule: "pgEnum", max: 1, owner: "Phase 1", reason: "removed" },
        { file: "lib/tenancy/app-role-runner.ts", rule: "ALTER ROLE", max: 1, owner: "Phase 1", reason: "deleted" },
      ]),
    ).toEqual(["lib/tenancy/schema.ts: pgEnum", "lib/tenancy/app-role-runner.ts: ALTER ROLE"]);
  });

  it("ignores identifiers, comments, and Tailwind classes that only look like SQL", () => {
    expect(scanSource("const exampleNotifyFailure = 1; // TRUNCATE everything", ".ts")).toEqual(new Map());
    expect(scanSource('<span className="truncate">x</span>', ".tsx")).toEqual(new Map());
  });

  it("catches the constructs it exists to catch", () => {
    const found = scanSource(
      "await db.execute(sql`select pg_try_advisory_lock(1)`); await tx.execute(sql`SET LOCAL app.x = 'on'`);",
      ".ts",
    );
    expect(found.get("advisory lock")).toBe(1);
    expect(found.get("SET LOCAL")).toBe(1);
  });

  it("keeps the Server Actions body limit within Lambda@Edge's 1 MB origin-request body", () => {
    const cfg = readFileSync(path.join(ROOT, "next.config.ts"), "utf8");
    const m = cfg.match(/bodySizeLimit:\s*"(\d+)mb"/);
    expect(m, "next.config.ts must set serverActions.bodySizeLimit in mb").not.toBeNull();
    expect(Number(m![1])).toBeLessThanOrEqual(1);
  });
});
