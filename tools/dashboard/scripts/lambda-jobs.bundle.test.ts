// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { MIGRATIONS_FOLDER } from "../lib/tenancy/migrate-runner";

// tools/dashboard, resolved from this file's own location rather than assumed from the process
// working directory: the pnpm/esbuild invocation and the release script path below need to run
// rooted here regardless of where `vitest` itself was launched from.
const DASHBOARD_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

/**
 * The flags this test bundles each handler with. Kept as its own array, never inlined into the
 * execFileSync call below, so the parity check against the release build's esbuild line and the
 * actual bundling invocation share exactly one list and cannot drift from each other by editing
 * only one of the two call sites.
 */
const TEST_ESBUILD_FLAGS = [
  "--bundle",
  "--platform=node",
  "--target=node24",
  "--format=cjs",
  "--conditions=react-server",
  "--tsconfig=tsconfig.json",
  // The bundle is minified, so the function's zip is small and starts fast;
  // --keep-names keeps each function's name, so an error stack in a customer's logs still names the
  // function that failed. Legal comments keep esbuild's default for bundles (collected at the end
  // of the file), so no --legal-comments flag here or in the release line.
  "--minify",
  "--keep-names",
];

/**
 * The two handlers jobs.zip carries, in the order of the shared list (scripts/jobs-handlers.json):
 * the jobs function's and the install function's. Each is an entry point and the file the release
 * build names its bundle.
 */
const HANDLERS = [
  { entry: "scripts/lambda-jobs.ts", file: "lambda-jobs.js" },
  { entry: "scripts/lambda-install.ts", file: "lambda-install.js" },
] as const;

/** Bundles one handler to `out` with TEST_ESBUILD_FLAGS, the flags the release build ships with. */
function bundle(entry: string, out: string): void {
  try {
    execFileSync("pnpm", ["exec", "esbuild", entry, ...TEST_ESBUILD_FLAGS, `--outfile=${out}`], {
      stdio: "pipe",
      cwd: DASHBOARD_ROOT,
    });
  } catch (e) {
    const err = e as { stdout?: Buffer | string; stderr?: Buffer | string };
    // Without this, an esbuild failure surfaces as a bare non-zero exit with its captured
    // output discarded, which is undiagnosable from a CI log alone.
    throw new Error(
      `esbuild failed to bundle ${entry}:\n` + `--- stdout ---\n${err.stdout}\n--- stderr ---\n${err.stderr}`,
      { cause: e },
    );
  }
}

// Slow by nature: it shells out to a real bundler over each handler's whole import graph.
describe("the jobs handlers bundle", { timeout: 120_000 }, () => {
  it.each(HANDLERS)("$entry bundles with no externals and resolves server-only to its EMPTY build", ({ entry, file }) => {
    const dir = mkdtempSync(join(tmpdir(), "jobs-bundle-"));
    const out = join(dir, file);
    try {
      bundle(entry, out);

      const code = readFileSync(out, "utf8");

      // THE assertion that matters. `server-only` ships a throwing build and an empty one, and
      // picks between them on the `react-server` export condition. If --conditions ever stops
      // applying, the bundle silently carries the THROWING build and dies at runtime on the
      // first invocation rather than failing here. tsx --conditions=react-server is what makes
      // the same import work for `pnpm jobs:run` and `pnpm db:migrate` today.
      expect(code).not.toContain("cannot be imported from a Client Component");

      // Customer-edition C spec 4.7: nothing in the jobs bundle has any business with the client-IP
      // header, which only the web function's converter and the code that reads its request carry.
      // esbuild drops comments, so only code (a string literal) can trip this.
      expect(code).not.toContain("x-opsybots-client-ip");

      // The handler Lambda calls must actually be exported, and callable. A substring match on
      // "handler" would also pass on vendored AWS SDK code that has nothing to do with this export
      // (node-http-handler, eventstream handlers, handlerExecutionContext), so this loads the real
      // bundle and checks the actual export instead. Safe to require: each bundle only defines
      // functions at module scope, it does not invoke the handler on import.
      const mod = createRequire(import.meta.url)(out) as { handler?: unknown };
      expect(typeof mod.handler).toBe("function");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // Each handler bundle is minified with its function names kept. Minified output is a handful of very long lines, so the
  // newline count is the measure (the unminified bundle runs about one newline per 40 bytes);
  // --keep-names wraps each function in a call that carries its name as a string literal, and the
  // exported `handler` is one of them, so `"handler"` appears quoted only when the names are kept.
  it.each(HANDLERS)("$entry bundle is minified and keeps its function names", ({ entry, file }) => {
    const dir = mkdtempSync(join(tmpdir(), "jobs-bundle-min-"));
    const out = join(dir, file);
    try {
      bundle(entry, out);
      const code = readFileSync(out, "utf8");
      const newlines = code.split("\n").length - 1;
      expect(newlines, `${entry}: ${newlines} newlines in ${code.length} bytes`).toBeLessThan(code.length / 2000);
      expect(code).toContain('"handler"');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

/**
 * The customer edition's jobs.zip (customer-edition release engineering spec 4.9) is built by
 * tools/release/build-inside.sh from the shared handler list scripts/jobs-handlers.json. The build
 * must bundle the handlers this file checks, with the flags this file bundles with plus --metafile
 * for the SBOM, or what is tested here and what ships drift apart.
 */
const BUILD_INSIDE = join(DASHBOARD_ROOT, "..", "release", "build-inside.sh");

// build-inside.sh's two lines that tie the release bundle to the shared handler list, matched as whole
// lines so a hard-coded list, a second loop or a commented-out copy cannot satisfy them. The list is
// read at /build, the container path, so it is compared as text and never evaluated.
const LIST_READ_LINE = `  handlers="$(node -e 'process.stdout.write(require("/build/tools/dashboard/scripts/jobs-handlers.json").join(" "))')"`;
const LOOP_LINE = "  for handler in ${handlers}; do";

/**
 * The one live line of tools/release/build-inside.sh that runs esbuild, read fail-closed. Comment
 * lines are dropped first. Then exactly one line may name esbuild, and that line must be the
 * `pnpm exec esbuild` invocation, must not continue onto the next line, and must hold no single
 * quote, and every token after the entry must be a `--flag`. Anything else throws, so a second build
 * line, a continuation, a real line commented out with another build beneath it, a quoted extra
 * flag, or a bare word such as an unquoted `${EXTRA_ESBUILD_FLAGS:-}` each fail here instead of being
 * read as the build.
 */
function releaseEsbuild(): { flags: Set<string>; metafile: boolean; entry: string } {
  const live = readFileSync(BUILD_INSIDE, "utf8")
    .split("\n")
    .filter((l) => !l.trimStart().startsWith("#"));
  const named = live.filter((l) => /\besbuild\b/.test(l));
  if (named.length !== 1) {
    throw new Error(
      `tools/release/build-inside.sh: expected exactly one live line naming esbuild, found ${named.length}`,
    );
  }
  const line = named[0]!;
  if (!line.includes("pnpm exec esbuild ")) {
    throw new Error("tools/release/build-inside.sh: the esbuild line does not run `pnpm exec esbuild `");
  }
  if (line.trimEnd().endsWith("\\")) {
    throw new Error("tools/release/build-inside.sh: the esbuild line continues onto another line");
  }
  if (line.includes("'")) {
    throw new Error("tools/release/build-inside.sh: the esbuild line holds a single quote, which this parser does not read");
  }
  const tokens = line
    .slice(line.indexOf("pnpm exec esbuild ") + "pnpm exec esbuild ".length)
    .split(/\s+/)
    .map((t) => t.replace(/^"|"\)?$/g, "").replace(/\)$/, ""))
    .filter(Boolean);
  // A bare word is something the shell would expand or run into the command, which the filter
  // below would otherwise skip without a word.
  const bare = tokens.slice(1).filter((t) => !t.startsWith("--"));
  if (bare.length > 0) {
    throw new Error(`tools/release/build-inside.sh: the esbuild line holds a token that is not a --flag: ${bare.join(" ")}`);
  }
  return {
    entry: tokens[0] ?? "",
    flags: new Set(tokens.filter((t) => t.startsWith("--") && !t.startsWith("--outfile=") && !t.startsWith("--metafile="))),
    metafile: tokens.some((t) => t.startsWith("--metafile=")),
  };
}

describe("the release build's jobs zip", () => {
  it("bundles exactly the handlers this file checks, from the shared list", () => {
    const shared = JSON.parse(readFileSync(join(DASHBOARD_ROOT, "scripts", "jobs-handlers.json"), "utf8")) as string[];
    expect(shared.map((h) => `scripts/${h}.ts`)).toEqual(HANDLERS.map((h) => h.entry));
    expect(releaseEsbuild().entry).toBe("scripts/${handler}.ts");
  });

  it("builds its handlers from that shared list, not from a list written into the script", () => {
    const lines = readFileSync(BUILD_INSIDE, "utf8").split("\n");
    expect(lines.filter((l) => l === LIST_READ_LINE)).toHaveLength(1);
    expect(lines.filter((l) => l === LOOP_LINE)).toHaveLength(1);
    // The read line is the ONLY assignment to `handlers`: a later one would replace the shared list
    // before the loop and the jobs_zip.py call read it.
    expect(lines.filter((l) => /^\s*handlers=/.test(l))).toEqual([LIST_READ_LINE]);
  });

  it("runs esbuild inside that loop, once per handler, not before or after it", () => {
    releaseEsbuild(); // throws unless exactly one live line names esbuild
    const lines = readFileSync(BUILD_INSIDE, "utf8").split("\n");
    const loop = lines.indexOf(LOOP_LINE);
    expect(loop, "build-inside.sh: no handler loop").toBeGreaterThan(-1);
    const done = lines.indexOf("  done", loop);
    expect(done, "build-inside.sh: the handler loop has no closing `  done`").toBeGreaterThan(loop);
    const esbuildAt = lines.findIndex((l) => !l.trimStart().startsWith("#") && /\besbuild\b/.test(l));
    expect(esbuildAt, "build-inside.sh: no live esbuild line").toBeGreaterThan(-1);
    expect(esbuildAt).toBeGreaterThan(loop);
    expect(esbuildAt).toBeLessThan(done);
  });

  // runMigrations reads MIGRATIONS_FOLDER relative to the function's working directory, which for
  // the Lambda runtime is where jobs.zip unpacks. Nothing else ties the constant to what the zip
  // packs, so renaming the folder in code without moving the copy (or the reverse) fails here and
  // not on the first install. Matched as one whole live line, so a commented-out copy, a second copy
  // or a copy from another folder cannot satisfy it.
  it("packs the migrations folder into the zip under MIGRATIONS_FOLDER, after the handler loop and before the zip is written", () => {
    const lines = readFileSync(BUILD_INSIDE, "utf8").split("\n");
    const live = (l: string) => !l.trimStart().startsWith("#");
    const copyLine = `  cp -R tools/dashboard/${MIGRATIONS_FOLDER} "\${stage}/${MIGRATIONS_FOLDER}"`;
    expect(lines.filter((l) => live(l) && l === copyLine)).toHaveLength(1);
    // That is also the only live line that reads the folder or writes it into the stage.
    expect(lines.filter((l) => live(l) && l.includes(`tools/dashboard/${MIGRATIONS_FOLDER}`))).toEqual([copyLine]);
    const loop = lines.indexOf(LOOP_LINE);
    const done = lines.indexOf("  done", loop);
    expect(done, "build-inside.sh: the handler loop has no closing `  done`").toBeGreaterThan(loop);
    const zipAt = lines.findIndex((l) => live(l) && l.includes('zipwriter.py "${stage}" "${out}/jobs.zip"'));
    expect(zipAt, "build-inside.sh: no live line writes jobs.zip").toBeGreaterThan(-1);
    const copyAt = lines.indexOf(copyLine);
    expect(copyAt).toBeGreaterThan(done);
    expect(copyAt).toBeLessThan(zipAt);
  });

  // THE assertion the flags need. The release build and this test each invoke esbuild independently,
  // so nothing else keeps them from drifting apart: drop --conditions=react-server from the release
  // line and the bundling test above keeps running with its OWN flags, stays green, and the zip
  // ships the THROWING build of `server-only` (see the comment above). The sets are compared, so a
  // reorder on either side is not a difference, and a non-empty string names the flags that differ.
  it("runs esbuild with the flags this file bundles with, plus --metafile", () => {
    const release = releaseEsbuild();
    const testFlags = new Set(TEST_ESBUILD_FLAGS);
    const onlyRelease = [...release.flags].filter((f) => !testFlags.has(f)).sort();
    const onlyTest = [...testFlags].filter((f) => !release.flags.has(f)).sort();
    const problems = [
      onlyRelease.length > 0 ? `the release build has, this test does not: ${onlyRelease.join(", ")}` : null,
      onlyTest.length > 0 ? `this test has, the release build does not: ${onlyTest.join(", ")}` : null,
    ].filter((p): p is string => p !== null);
    expect(problems.join("; ")).toBe("");
    expect(release.metafile).toBe(true);
  });
});
