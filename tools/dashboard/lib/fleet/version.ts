// SPDX-License-Identifier: Apache-2.0
// Pure deployed-vs-latest bundle-version comparison. No I/O.
// Versions are the CFN ArtifactVersion strings: "vMAJOR.MINOR.PATCH" for a published release, or
// "vMAJOR.MINOR.PATCH-main.<sha7>" for the canary, which runs main's build of that release
// line and so compares as that release.

export type VersionState = "current" | "outdated" | "unknown";

function parse(v: string | null | undefined): [number, number, number] | null {
  if (!v) return null;
  const m = /^v(\d+)\.(\d+)\.(\d+)(?:-main\.[0-9a-f]{7})?$/.exec(v.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

/** Compare a deployed bundle version against the latest published version.
 *  - "unknown": deployed is missing/unparseable (a pre-C deployment with no ARTIFACT_VERSION env var).
 *  - "outdated": deployed parses and is strictly behind latest.
 *  - "current": deployed equals or (defensively) exceeds latest. */
export function compareVersions(deployed: string | null | undefined, latest: string): VersionState {
  const d = parse(deployed);
  const l = parse(latest);
  if (!d || !l) return "unknown";
  for (let i = 0; i < 3; i++) {
    if (d[i]! < l[i]!) return "outdated";
    if (d[i]! > l[i]!) return "current";
  }
  return "current";
}
