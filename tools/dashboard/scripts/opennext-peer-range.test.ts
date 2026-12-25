// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import semver from "semver";

/**
 * The serverless roadmap's peer-range check (Phase 3, spec 5.3 item 2). OpenNext patches Next's
 * server at build time and declares the Next versions it was tested against; a `next` bump outside
 * that range can build cleanly and still break at runtime on Lambda. This runs in the plain
 * `pnpm test`, before any build, so a Dependabot bump of either package fails on its own PR.
 */

const DASHBOARD_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

type Manifest = {
  version: string;
  peerDependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
};

/**
 * The INSTALLED package's manifest, read by path. Not require.resolve: @opennextjs/aws's exports
 * map sends every subpath, package.json included, to ./dist/*, where no package.json exists.
 */
function installed(name: string): Manifest {
  const file = join(DASHBOARD_ROOT, "node_modules", ...name.split("/"), "package.json");
  return JSON.parse(readFileSync(file, "utf8")) as Manifest;
}

describe("OpenNext and Next versions", () => {
  it("the installed next satisfies @opennextjs/aws's declared peer range", () => {
    const nextVersion = installed("next").version;
    const range = installed("@opennextjs/aws").peerDependencies?.next;
    expect(range, "@opennextjs/aws declares no peerDependencies.next").toBeTypeOf("string");
    // semver.validRange("") and semver.validRange("   ") both return "*", so validRange alone
    // would not catch an empty or blank peerDependencies.next; check trim() first.
    expect(
      range!.trim().length > 0,
      `@opennextjs/aws's peerDependencies.next is empty ("${range}")`,
    ).toBe(true);
    expect(
      semver.validRange(range!),
      `@opennextjs/aws's peerDependencies.next "${range}" is not a valid semver range`,
    ).not.toBeNull();
    expect(
      semver.satisfies(nextVersion, range!),
      `next ${nextVersion} is outside @opennextjs/aws's peer range "${range}"`,
    ).toBe(true);
  });

  // A range would let a lockfile refresh move OpenNext, and so the bundle, without a reviewed bump.
  it("pins @opennextjs/aws to an exact version", () => {
    const pkg = JSON.parse(readFileSync(join(DASHBOARD_ROOT, "package.json"), "utf8")) as Manifest;
    const spec = pkg.devDependencies?.["@opennextjs/aws"];
    expect(spec, "package.json devDependencies has no @opennextjs/aws").toBeTypeOf("string");
    expect(semver.valid(spec!), `"${spec}" is a range, not an exact version`).toBe(spec);
  });
});
