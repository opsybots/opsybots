// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DASHBOARD_ROOT } from "@/test/source-scan";
import { RELEASE_KINDS } from "./release-index";

/**
 * Every deployed dashboard reads releases/index.json strictly (customer-edition I spec 4.3): an
 * unknown `kind` makes the WHOLE index unreadable. The writer's kinds live in tools/release/notes.py
 * (`KINDS`), so a kind added there without the reader knowing it would blind every install to every
 * release. This test reads the Python tuple and fails when the two lists disagree.
 */
const NOTES_PY = join(DASHBOARD_ROOT, "..", "release", "notes.py");

/** The strings of `KINDS = (...)` in notes.py, in order. */
function pythonKinds(): string[] {
  const source = readFileSync(NOTES_PY, "utf8");
  const matches = [...source.matchAll(/^KINDS = \(([^)]*)\)/gm)];
  expect(matches, "notes.py defines KINDS exactly once, as a tuple on one line").toHaveLength(1);
  return [...matches[0]![1]!.matchAll(/"([^"]*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]!);
}

describe("release kinds (customer-edition I spec 4.3)", () => {
  it("reads at least one kind from notes.py, so the comparison below is not vacuous", () => {
    expect(pythonKinds().length).toBeGreaterThan(0);
  });

  it("are the kinds tools/release/notes.py writes, in the same order", () => {
    expect([...RELEASE_KINDS]).toEqual(pythonKinds());
  });
});
