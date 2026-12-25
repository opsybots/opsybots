// SPDX-License-Identifier: Apache-2.0
/**
 * The regional release index (customer-edition check-in and updates spec 4.4): the public
 * `releases/index.json` that tools/release/record.py (`build_index`) writes into each region's
 * artifacts bucket. The dashboard reads its own region's copy once a day to learn of new releases.
 *
 * The index is data from outside the install, so it is read the strict way: any field that is
 * missing, mistyped or inconsistent with another makes the WHOLE index unreadable (null). A partial
 * index is never returned, because a release list with one entry quietly dropped could hide the
 * very security release the customer needs to see. A key this build does not know is ignored, so a
 * later additive field does not strand an older install.
 *
 * Pure: no `server-only`, no AWS, no `next/*`, because the jobs bundle and pages both import it.
 */
import { CalendarDate, UtcInstant } from "./dates";
import { compareRelease, lineOf, parseRelease, type Release } from "@/lib/install/versions";

export type ReleaseKind = "feature" | "security" | "maintenance";

/** tools/release/notes.py's `KINDS`, in its order; release-kinds.test.ts fails when the two disagree. */
export const RELEASE_KINDS: readonly ReleaseKind[] = ["feature", "security", "maintenance"];

export interface IndexLine {
  /** "X.Y". */
  line: string;
  /** YYYY-MM-DD. */
  firstReleasedOn: string;
  /** YYYY-MM-DD, the day the next line shipped, or null: the newest line has no end yet. */
  supportEndsOn: string | null;
  /** The highest version on this line, "vX.Y.Z". */
  latest: string;
}

export interface IndexRelease {
  /** "vX.Y.Z". */
  version: string;
  /** "X.Y", always `lineOf(version)`. */
  line: string;
  /** YYYY-MM-DD. */
  releasedOn: string;
  kind: ReleaseKind;
  /** Advisory ids (CVE, GHSA or OPSYBOTS-YYYY-NNN) the release fixes; empty for a feature release. */
  advisories: string[];
}

export interface ReleaseIndex {
  /** The instant the index was last written, YYYY-MM-DDTHH:MM:SSZ. */
  updatedAt: string;
  /** Newest line first. */
  lines: IndexLine[];
  /** Newest version first. */
  releases: IndexRelease[];
}

/** The index of one region's public artifacts bucket. */
export function releaseIndexUrl(region: string): string {
  return `https://opsybots-artifacts-${region}.s3.${region}.amazonaws.com/releases/index.json`;
}

/** The only index format this build reads. A later format is a different object, not this one. */
const SCHEMA = 1;

/** "X.Y" with no leading zeros, the one spelling record.py writes. */
const LINE = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/;

/**
 * An advisory id is rendered back to the customer, so only a short run of letters, digits and
 * hyphens is accepted. It is deliberately not the writer's exact CVE/GHSA/OPSYBOTS pattern: a new
 * advisory scheme must not make every older install refuse the whole index.
 */
const ADVISORY = /^[A-Za-z0-9-]{1,64}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isDate(value: unknown): value is string {
  return CalendarDate.safeParse(value).success;
}

/** A product version in its one canonical spelling, vX.Y.Z; a canary's suffix is not a release. */
function readVersion(value: unknown): Release | null {
  const release = parseRelease(value);
  if (!release) return null;
  return value === `v${release.major}.${release.minor}.${release.patch}` ? release : null;
}

function readLine(value: unknown): IndexLine | null {
  if (!isRecord(value)) return null;
  const { line, firstReleasedOn, supportEndsOn, latest } = value;
  if (typeof line !== "string" || !LINE.test(line)) return null;
  if (!isDate(firstReleasedOn)) return null;
  // Absent (a 0.x line, in an index from before v2.0.0) and null (the newest line) both mean "no end date".
  if (supportEndsOn !== undefined && supportEndsOn !== null && !isDate(supportEndsOn)) return null;
  const newest = readVersion(latest);
  if (!newest || lineOf(newest) !== line) return null;
  return {
    line,
    firstReleasedOn,
    supportEndsOn: supportEndsOn ?? null,
    latest: latest as string,
  };
}

function readRelease(value: unknown): { release: IndexRelease; parsed: Release } | null {
  if (!isRecord(value)) return null;
  const { version, line, releasedOn, kind, advisories } = value;
  const parsed = readVersion(version);
  if (!parsed || line !== lineOf(parsed)) return null;
  if (!isDate(releasedOn)) return null;
  if (typeof kind !== "string" || !(RELEASE_KINDS as readonly string[]).includes(kind)) return null;
  if (!Array.isArray(advisories)) return null;
  if (!advisories.every((a) => typeof a === "string" && ADVISORY.test(a))) return null;
  return {
    release: {
      version: version as string,
      line: line as string,
      releasedOn,
      kind: kind as ReleaseKind,
      advisories: [...(advisories as string[])],
    },
    parsed,
  };
}

/**
 * The index, or null when it is not the format this build reads. Lines and releases come back
 * newest first by number (v0.10.0 above v0.9.0), whatever order the file listed them in.
 */
export function parseReleaseIndex(json: unknown): ReleaseIndex | null {
  if (!isRecord(json)) return null;
  if (json.schema !== SCHEMA) return null;
  if (!UtcInstant.safeParse(json.updatedAt).success) return null;
  if (!Array.isArray(json.lines) || !Array.isArray(json.releases)) return null;

  const lines: IndexLine[] = [];
  const lineNames = new Set<string>();
  for (const raw of json.lines) {
    const line = readLine(raw);
    if (!line || lineNames.has(line.line)) return null;
    lineNames.add(line.line);
    lines.push(line);
  }

  const releases: { release: IndexRelease; parsed: Release }[] = [];
  const versions = new Set<string>();
  for (const raw of json.releases) {
    const read = readRelease(raw);
    if (!read || versions.has(read.release.version) || !lineNames.has(read.release.line)) return null;
    versions.add(read.release.version);
    releases.push(read);
  }

  lines.sort((a, b) => compareRelease(lineStart(b), lineStart(a)));
  releases.sort((a, b) => compareRelease(b.parsed, a.parsed));

  return {
    updatedAt: json.updatedAt as string,
    lines,
    releases: releases.map((r) => r.release),
  };
}

/** A line's first version, "X.Y.0", so lines order by the same numeric comparison as releases. */
function lineStart(line: IndexLine): Release {
  const [major, minor] = line.line.split(".").map(Number);
  return { major: major!, minor: minor!, patch: 0 };
}
