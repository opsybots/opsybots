// SPDX-License-Identifier: Apache-2.0
export interface ReleaseLine {
  line: string;
  firstReleasedOn: string;
}

/**
 * This build's version line and the date that line was first released. The install function refuses
 * a template whose version is on another line (lib/install/prepare.ts): the package is broken.
 *
 * Compiled in. NEVER read it from the environment, which the template sets: the check compares the
 * two, so it must not take both sides from the same place.
 *
 * Cutting a line sets both values by hand in the release commit, with the planned release date
 * (UTC); patch releases leave them alone. The release preflight (tools/release/preflight.py) refuses a release tagged vX.Y.Z that
 * does not carry line X.Y (R3), a vX.Y.0 whose date is not the day it ships (R4a), and a patch whose
 * date is not its vX.Y.0's (R4b); release-line.test.ts fails sooner, on any commit whose line is not
 * the product version's (customer-edition release engineering spec 4.1).
 */
export const RELEASE_LINE: ReleaseLine = { line: "2.2", firstReleasedOn: "2026-12-26" };
