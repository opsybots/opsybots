// SPDX-License-Identifier: Apache-2.0
/**
 * Product versions as the install function reads them (customer-edition install package spec 4.6):
 * vX.Y.Z with an optional suffix, ordered by the three numbers alone.
 *
 * Each part compares as a number, never as text, because "10" sorts before "9" as text: v1.10.0 is
 * newer than v1.9.0. A suffix (a canary's v0.38.0-main.abc1234) is accepted and ignored for ordering,
 * so it can never make a version read older or newer than its numbers say.
 */
export interface Release {
  major: number;
  minor: number;
  patch: number;
}

const RELEASE = /^v(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?$/;

/** The version's numbers, or null when the value is not a product version. */
export function parseRelease(text: unknown): Release | null {
  if (typeof text !== "string") return null;
  const m = RELEASE.exec(text);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]) };
}

/** Negative when `a` is older than `b`, zero when their numbers are equal, positive when newer. */
export function compareRelease(a: Release, b: Release): number {
  return a.major - b.major || a.minor - b.minor || a.patch - b.patch;
}

/** The release line, "X.Y": what RELEASE_LINE.line names. */
export function lineOf(r: Release): string {
  return `${r.major}.${r.minor}`;
}
