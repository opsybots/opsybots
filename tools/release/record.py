# SPDX-License-Identifier: Apache-2.0
"""Release records and the release index (customer-edition release engineering spec 4.6).

releases/vX.Y.Z.json, one per region and write-once, says what a release is: its version, line,
dates, kind, advisories, commit, the run that made it, its notes, and every artifact in that region
with its keys, hashes, signing job and `license`, the SPDX expression it ships under (Apache-2.0 from
v2.0.0; the records before it name two licenses). Its presence in a bucket means the release is complete
there. releases/index.json, the one mutable file, is computed from the records alone, so a lost
index can always be rebuilt. It starts at LISTED_FROM: the records of older releases stay in the bucket,
unlisted. There is no stored status: a reader derives "supported" from supportEndsOn (the last supported
day, inclusive) and today's date.
"""

from __future__ import annotations

import copy
import re
from datetime import date, datetime

import notes
from versions import Line, Version, next_line_first_release

SIGNED_KINDS = ("agent", "function", "dashboard-web", "dashboard-jobs")
UNSIGNED_KINDS = ("dashboard-assets", "template")
# What may differ between two regions' records of one release (spec 4.6): the region and bucket,
# the region's profile version, each artifact's signed hash, size and job, and the run attempt
# (a resumed run writes later attempts' records).
PER_REGION_TOP = ("region", "bucket", "signingProfileVersionArn", "runAttempt")
PER_REGION_ARTIFACT = ("sha256", "bytes", "signingJobId")
BUCKETS = ("public", "private")
# The first open source release (open source v2 design, section 6). The index lists nothing before it.
LISTED_FROM = Version(2, 0, 0)
RELEASED_AT = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
COMMIT_SHA = re.compile(r"[0-9a-f]{40}")


def released_on(released_at: str) -> str:
    return datetime.strptime(released_at, "%Y-%m-%dT%H:%M:%SZ").date().isoformat()


def _check_iso_date(field: str, text: str) -> None:
    try:
        day = date.fromisoformat(text)
    except (TypeError, ValueError):
        day = None
    if day is None or day.isoformat() != text:
        raise ValueError(f"{field} must be an ISO date (YYYY-MM-DD), got {text!r}")


def _check_artifact(a: dict) -> None:
    for key in ("name", "kind", "key", "bytes", "unsignedSha256", "sha256", "license"):
        if key not in a:
            raise ValueError(f"artifact {a.get('name')}: missing {key}")
    if not isinstance(a["license"], str) or not a["license"].strip():
        raise ValueError(f"artifact {a['name']}: license must be an SPDX expression, got {a['license']!r}")
    if a["kind"] in SIGNED_KINDS:
        for key in ("unsignedKey", "signingJobId", "sbom"):
            if key not in a:
                raise ValueError(f"signed artifact {a['name']}: missing {key}")
    elif a["kind"] in UNSIGNED_KINDS:
        if "unsignedKey" in a or "signingJobId" in a:
            raise ValueError(f"unsigned artifact {a['name']} carries signing fields")
        if a["unsignedSha256"] != a["sha256"]:
            raise ValueError(f"unsigned artifact {a['name']}: unsignedSha256 must equal sha256")
    else:
        raise ValueError(f"artifact {a['name']}: unknown kind {a['kind']}")


def build_record(
    *,
    version: str,
    released_at: str,
    line_first_released_on: str,
    kind: str,
    advisories: list[str],
    commit: str,
    run_id: int | None,
    run_attempt: int | None,
    notes_markdown: str,
    region: str,
    bucket: str,
    profile_version_arn: str,
    artifacts: list[dict],
) -> dict:
    v = Version.parse(version)
    if not RELEASED_AT.fullmatch(released_at):
        raise ValueError(f"released_at must be YYYY-MM-DDTHH:MM:SSZ (UTC), got {released_at!r}")
    try:
        on = released_on(released_at)
    except ValueError as e:
        raise ValueError(f"released_at is not a real UTC time: {released_at!r} ({e})") from e
    _check_iso_date("line_first_released_on", line_first_released_on)
    if v.starts_line and line_first_released_on != on:
        raise ValueError(f"{version} cuts line {v.line}: lineFirstReleasedOn {line_first_released_on} must be its own release date {on}")
    if not COMMIT_SHA.fullmatch(commit):
        raise ValueError(f"commit must be 40 lowercase hex characters (a full git sha), got {commit!r}")
    if (run_id is None) != (run_attempt is None):
        raise ValueError("run_id and run_attempt are set together or not at all (a break-glass record has neither)")
    if bucket not in BUCKETS:
        raise ValueError(f"bucket must be public or private, got {bucket!r}")
    if kind not in notes.KINDS:
        raise ValueError(f"kind must be one of {', '.join(notes.KINDS)}, got {kind!r}")
    bad = [a for a in advisories if not notes.ADVISORY.fullmatch(a)]
    if bad:
        raise ValueError(f"advisories must be advisory ids (CVE, GHSA or OPSYBOTS-YYYY-NNN), got {bad}")
    problem = notes.kind_problem(notes.Notes(kind, tuple(advisories), "x\n"), v.starts_line)
    if problem:
        raise ValueError(f"kind {kind} does not fit {version}: {problem}")
    for a in artifacts:
        _check_artifact(a)
    names = [a["name"] for a in artifacts]
    if len(names) != len(set(names)):
        raise ValueError("artifact names repeat")
    rec = {
        "schema": 1,
        "version": version,
        "line": str(v.line),
        "lineFirstReleasedOn": line_first_released_on,
        "releasedOn": on,
        "releasedAt": released_at,
        "kind": kind,
        "advisories": list(advisories),
        "commit": commit,
    }
    # A break-glass record has neither (spec 4.4): the audit then needs a committed exception.
    if run_id is not None:
        rec["runId"] = run_id
        rec["runAttempt"] = run_attempt
    rec.update(
        {
            "notesMarkdown": notes_markdown,
            "region": region,
            "bucket": bucket,
            "signingProfileVersionArn": profile_version_arn,
            "artifacts": sorted(artifacts, key=lambda a: (a["kind"], a["name"])),
        }
    )
    return rec


def comparable(record: dict) -> dict:
    """The part of a record every region must agree on."""
    rec = copy.deepcopy(record)
    for key in PER_REGION_TOP:
        rec.pop(key, None)
    for a in rec.get("artifacts", []):
        for key in PER_REGION_ARTIFACT:
            a.pop(key, None)
    return rec


def disagreements(record: dict, others: list[dict]) -> list[str]:
    mine = comparable(record)
    out = []
    for other in others:
        if other.get("version") != record["version"]:
            out.append(f"the {other.get('region')} record names {other.get('version')}, not {record['version']}")
        elif comparable(other) != mine:
            out.append(f"the {other.get('region')} record of {record['version']} differs from this one")
    return out


# THE INDEX FORMAT IS A CONTRACT WITH EVERY DEPLOYED DASHBOARD. Each install reads its region's
# releases/index.json once a day and parses it strictly (customer-edition I spec 4.3): a field that
# is missing, renamed, respelled or of another type, a `kind` outside notes.KINDS, or a date or
# version in another format makes the WHOLE index unreadable to it, so it would never see another
# release, security releases included. A new field is safe (readers ignore keys they do not know);
# changing any existing field's name, spelling, kind values or format needs `schema: 2`, which every
# dashboard already deployed refuses, so ship the reader for it first.
def build_index(records: list[dict], updated_at: str) -> dict:
    """The index of one bucket, from that bucket's records alone, LISTED_FROM and later."""
    places = {(r["region"], r["bucket"]) for r in records}
    if len(places) > 1:
        raise ValueError(f"records come from more than one region and bucket: {sorted(places)}")
    seen: set[str] = set()
    listed = []
    for r in records:
        version = Version.parse(r["version"])
        if r["version"] in seen:
            raise ValueError(f"{r['version']} appears twice in one bucket")
        seen.add(r["version"])
        if r["line"] != str(version.line):
            raise ValueError(f"{r['version']} is on line {version.line}, but its record says {r['line']}")
        if not version < LISTED_FROM:
            listed.append(r)
    by_line: dict[Line, list[dict]] = {}
    for r in listed:
        by_line.setdefault(Line.parse(r["line"]), []).append(r)
    first: dict[Line, date] = {}
    for line, recs in by_line.items():
        start = [r for r in recs if Version.parse(r["version"]).starts_line]
        if not start:
            raise ValueError(f"line {line} has records but no {line}.0 record")
        first[line] = date.fromisoformat(start[0]["releasedOn"])
    lines = []
    for line in sorted(by_line, reverse=True):
        ends = next_line_first_release(line, first)
        # `lts` means nothing any more, and is always true for the dashboards before v2.0.0: they refuse an
        # index whose lines lack it, and one on an X.0 line is offered no line that says false, so a v1.0
        # install would never be told of a newer release, security releases included.
        entry = {"line": str(line), "lts": True, "firstReleasedOn": first[line].isoformat(), "supportEndsOn": ends.isoformat() if ends else None}
        entry["latest"] = str(max(Version.parse(r["version"]) for r in by_line[line]))
        lines.append(entry)
    releases = [
        {"version": r["version"], "line": r["line"], "releasedOn": r["releasedOn"], "kind": r["kind"], "advisories": r["advisories"]}
        for r in sorted(listed, key=lambda r: Version.parse(r["version"]), reverse=True)
    ]
    return {"schema": 1, "updatedAt": updated_at, "lines": lines, "releases": releases}


def latest_version(index: dict) -> str | None:
    """The highest listed version: what agents/latest says. A patch to an older line would not move it
    backwards."""
    versions = [Version.parse(r["version"]) for r in index.get("releases", [])]
    return str(max(versions)) if versions else None
