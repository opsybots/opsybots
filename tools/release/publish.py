# SPDX-License-Identifier: Apache-2.0
"""One region's publish leg (customer-edition release engineering spec 4.4).

For every code artifact: put the unsigned build in staging (If-None-Match), sign it with the region's
pinned release profile, check the signing job (Succeeded, not revoked, the pinned profile version,
this staging object as its source), check the signed zip against the unsigned build
(verify_artifact.py), then put the signed zip, the unsigned zip, the .zip.sha256, the SBOM and (for
an agent) the deps sidecar into the destination, write-once. Then web-assets.zip and the rendered
templates. Last, still in this leg: this region's releases/vX.Y.Z.json (the private record first,
when there is one), whose presence means "complete in this region", then releases/index.json and
agents/latest.

Every check that needs no signing happens before the leg's first write: each bucket it writes
(public, private, staging) is listed, so a missing or mistyped one stops it; every artifact's signing
token is built, so one longer than 64 characters stops it; a record already stored
for this version must be the one this leg would write for this region and bucket and profile;
this leg's record must agree with the other regions' records; and the index this leg will write
must build from the bucket's records and this leg's own, and list this leg's version. After the artifacts are placed, a
stored record must also describe exactly what was placed, or the leg refuses and writes no record.
Every step is idempotent: an object already there is reused only after it is downloaded and checked
against this run's build (and, for a signed zip, against the signing job this run checked), so
GitHub's "Re-run failed jobs" resumes a leg that died part way. The dashboard's zips go, during 0.x,
to the private release bucket in us-east-1 only, with their own record (decision 14), and the dashboard
template (layout.DASHBOARD_TEMPLATES) goes with them (customer-edition install package, decision 19);
every other template is public in every region from the start, and from v1.0.0 both are.

    python3 tools/release/publish.py --region <r> --preflight <outputs.json> \\
        --agents-dir <dir> --agents-digest <sha256> --dashboard-dir <dir> --dashboard-digest <sha256>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import layout  # noqa: E402
import license as license_terms  # noqa: E402
import notes as notes_mod  # noqa: E402
import render as render_mod  # noqa: E402
from awscli import Aws  # noqa: E402
from record import LISTED_FROM, build_index, build_record, comparable, disagreements, latest_version  # noqa: E402
from signing import ReleaseError, bounded_token, put_exact, sha256, stage_and_sign  # noqa: E402
from signing import check_profile as check_signer_profile  # noqa: E402
from verify_artifact import load_format, verify  # noqa: E402
from versions import Version  # noqa: E402

REPO = HERE.parents[1]
PROFILES_FILE = REPO / ".github" / "release" / "signing-profiles.json"


PublishError = ReleaseError


@dataclass
class Leg:
    version: str
    region: str
    regions: list[str]
    commit: str
    released_at: str
    line_first_released_on: str
    kind: str
    advisories: list[str]
    notes_markdown: str
    run_id: int | None
    run_attempt: int | None
    profile_name: str
    pinned: dict  # {"profileVersion": ..., "profileVersionArn": ...} for this region
    artifacts: list[layout.Artifact]
    builds: dict[str, Path]  # "agents" | "dashboard" -> build output directory
    templates: dict[str, str]  # path -> rendered text
    fmt: dict = field(default_factory=load_format)
    public_bucket: str = ""
    staging_bucket: str = ""
    private_bucket: str = ""


def check_profile(aws, leg: Leg) -> None:
    check_signer_profile(aws, leg.profile_name, leg.pinned, leg.region)


def signing_token(version: str, released_at: str, name: str, unsigned_sha256: str) -> str:
    """The signing job's client token (spec 4.4): the version, preflight's releasedAt as Unix seconds,
    the artifact and the first 16 hex of its unsigned build. releasedAt is fixed per dispatch and kept
    by "Re-run failed jobs" and by a break-glass resume, so a resumed leg gets its own jobs back; a
    fresh dispatch of the version has a new one, so it never gets back an aborted run's jobs, which
    the runbook may have revoked (the release owner's ruling, 2026-10-08). Signer documents no length limit; 64 characters
    is the common AWS idempotency-token bound (signing.TOKEN_LIMIT). The longest token today is 55
    characters (v0.36.0, a ten-digit stamp, reliability-scanner); with a version like v10.10.10 it is
    57. A sub-project E function's name, function-<n>, therefore has about 17 characters for <n>."""
    stamp = int(datetime.strptime(released_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    return bounded_token(f"{version}-{stamp}-{name}-{unsigned_sha256[:16]}")


def sign_and_place(aws, leg: Leg, art: layout.Artifact, dest: str, work: Path) -> dict:
    v = leg.version
    unsigned = leg.builds[art.build_dir] / art.build_file
    usha = sha256(unsigned)

    job_id, signed = stage_and_sign(
        aws,
        profile=leg.profile_name,
        pinned_version=leg.pinned["profileVersion"],
        bucket=leg.staging_bucket,
        staging_key=art.staging_key(v),
        unsigned=unsigned,
        dest_prefix=art.signed_prefix(v),
        token=signing_token(v, leg.released_at, art.name, usha),
        fmt=leg.fmt,
        work=work,
        label=art.name,
    )

    meta = {"unsigned-sha256": usha, "signing-job-id": job_id}
    if aws.put_if_absent(dest, art.key(v), signed, "application/zip", meta) == "exists":
        existing = work / f"{art.name}.existing.zip"
        aws.get(dest, art.key(v), existing)
        bad = verify(existing, unsigned, leg.fmt)
        if bad:
            raise PublishError(f"s3://{dest}/{art.key(v)} already exists and is not this build signed: {bad}")
        recorded = (aws.head(dest, art.key(v)) or {}).get("Metadata", {}).get("signing-job-id")
        if recorded != job_id:
            raise PublishError(
                f"s3://{dest}/{art.key(v)} was signed by job {recorded}, not by job {job_id}, the one this run "
                "checked: a human resolves this (the release runbook, 'Resume and a partial publish')"
            )
        signed = existing
    ssha = sha256(signed)

    put_exact(aws, dest, art.unsigned_key(v), unsigned, "application/zip")
    sidecar = work / f"{art.name}.zip.sha256"
    sidecar.write_text(f"{ssha}  {art.base}.zip\n")
    put_exact(aws, dest, art.sha_key(v), sidecar, "text/plain; charset=utf-8")
    sbom = leg.builds[art.build_dir] / f"{art.build_file}.cdx.json"
    put_exact(aws, dest, art.sbom_key(v), sbom, "application/vnd.cyclonedx+json")
    if art.kind == "agent":
        put_exact(aws, dest, art.deps_key(v), leg.builds["agents"] / f"{art.build_file}.deps.txt", "text/plain; charset=utf-8")
    return {
        "name": art.name,
        "kind": art.kind,
        "license": license_terms.product_spdx(),
        "key": art.key(v),
        "unsignedKey": art.unsigned_key(v),
        "bytes": signed.stat().st_size,
        "unsignedSha256": usha,
        "sha256": ssha,
        "signingJobId": job_id,
        "sbom": {"key": art.sbom_key(v), "sha256": sha256(sbom)},
    }


def unsigned_entry(name: str, kind: str, key: str, path: Path) -> dict:
    h = sha256(path)
    return {"name": name, "kind": kind, "license": license_terms.product_spdx(), "key": key, "bytes": path.stat().st_size, "unsignedSha256": h, "sha256": h}


def planned_comparable(leg: Leg, artifacts: list[layout.Artifact], with_assets: bool, templates: list[str], bucket: str) -> dict:
    """The part of this leg's record every region agrees on, known before anything is signed."""
    return comparable(planned_record(leg, artifacts, with_assets, templates, bucket))


def planned_record(leg: Leg, artifacts: list[layout.Artifact], with_assets: bool, templates: list[str], bucket: str) -> dict:
    """This leg's record as far as it is known before anything is signed (signed hashes, sizes and job
    ids are blank)."""
    v = leg.version
    entries = []
    for art in artifacts:
        unsigned = leg.builds[art.build_dir] / art.build_file
        entries.append({
            "name": art.name, "kind": art.kind, "license": license_terms.product_spdx(), "key": art.key(v), "unsignedKey": art.unsigned_key(v),
            "bytes": 0, "unsignedSha256": sha256(unsigned), "sha256": "", "signingJobId": "",
            "sbom": {"key": art.sbom_key(v), "sha256": sha256(leg.builds[art.build_dir] / f"{art.build_file}.cdx.json")},
        })
    if with_assets:
        entries.append(unsigned_entry("dashboard-assets", "dashboard-assets", f"dashboard/{v}/web-assets.zip", leg.builds["dashboard"] / "web-assets.zip"))
    for path in templates:
        text = leg.templates[path]
        h = hashlib.sha256(text.encode()).hexdigest()
        entries.append({
            "name": Path(path).name, "kind": "template", "license": license_terms.product_spdx(), "key": layout.template_key(v, path),
            "bytes": len(text.encode()), "unsignedSha256": h, "sha256": h,
        })
    return make_record(leg, entries, bucket)


def make_record(leg: Leg, entries: list[dict], bucket: str) -> dict:
    return build_record(
        version=leg.version, released_at=leg.released_at, line_first_released_on=leg.line_first_released_on,
        kind=leg.kind, advisories=leg.advisories, commit=leg.commit, run_id=leg.run_id, run_attempt=leg.run_attempt,
        notes_markdown=leg.notes_markdown, region=leg.region, bucket=bucket,
        profile_version_arn=leg.pinned["profileVersionArn"], artifacts=entries,
    )


def existing_record(aws, bucket: str, version: str, work: Path) -> dict | None:
    key = layout.record_key(version)
    if aws.head(bucket, key) is None:
        return None
    path = work / f"existing-{bucket}.json"
    aws.get(bucket, key, path)
    return json.loads(path.read_text())


@dataclass(frozen=True)
class PublishSet:
    """One record's worth of artifacts and the bucket they go to."""

    bucket: str
    label: str  # the record's `bucket` field: "public" | "private"
    artifacts: list[layout.Artifact]
    with_assets: bool
    templates: list[str]  # the paths (keys of Leg.templates) this set writes


def publish_sets(leg: Leg) -> list[PublishSet]:
    """What this leg publishes, public set first: the dashboard's zips, and the templates that follow
    them, go to the private bucket (in us-east-1 only) until v1.0.0 and into every region's public
    bucket from then on."""
    code = [a for a in leg.artifacts if a.kind in ("agent", "function")]
    dash = [a for a in leg.artifacts if a.kind in ("dashboard-web", "dashboard-jobs")]
    every = sorted(leg.templates)
    dash_templates = [p for p in every if p in layout.DASHBOARD_TEMPLATES]
    if layout.dashboard_is_public(leg.version):
        return [PublishSet(leg.public_bucket, "public", code + dash, True, every)]
    sets = [PublishSet(leg.public_bucket, "public", code, False, [p for p in every if p not in dash_templates])]
    if leg.region == layout.PRIVATE_REGION:
        sets.append(PublishSet(leg.private_bucket, "private", dash, True, dash_templates))
    return sets


def check_stored_record(leg: Leg, s: PublishSet, stored: dict, planned: dict) -> None:
    """A record already in the bucket must be the one this leg would write, for this region, bucket
    and profile. The signed hashes and job ids are compared once the artifacts are placed."""
    where = f"s3://{s.bucket}/{layout.record_key(leg.version)}"
    if comparable(stored) != planned:
        raise PublishError(f"{where} exists and differs from what this run would write: refusing before any write")
    for field_name, want in (("region", leg.region), ("bucket", s.label), ("signingProfileVersionArn", leg.pinned["profileVersionArn"])):
        if stored.get(field_name) != want:
            raise PublishError(f"{where} exists but its {field_name} is {stored.get(field_name)!r}, not {want!r}: refusing before any write")


def place_set(aws, leg: Leg, s: PublishSet, work: Path) -> list[dict]:
    """Sign and place every artifact of one set (write-once, checked). Returns the record's entries."""
    entries = [sign_and_place(aws, leg, art, s.bucket, work) for art in s.artifacts]
    v = leg.version
    if s.with_assets:
        assets = leg.builds["dashboard"] / "web-assets.zip"
        put_exact(aws, s.bucket, f"dashboard/{v}/web-assets.zip", assets, "application/zip")
        entries.append(unsigned_entry("dashboard-assets", "dashboard-assets", f"dashboard/{v}/web-assets.zip", assets))
    for path in s.templates:
        text = leg.templates[path]
        f = work / Path(path).name
        f.write_text(text, encoding="utf-8")
        put_exact(aws, s.bucket, layout.template_key(v, path), f, "text/yaml; charset=utf-8")
        entries.append(unsigned_entry(Path(path).name, "template", layout.template_key(v, path), f))
    return entries


def without_attempt(record: dict) -> dict:
    return {k: val for k, val in record.items() if k != "runAttempt"}


def bucket_records(aws, bucket: str, work: Path, skip: str | None = None) -> list[dict]:
    """Every object under releases/v in `bucket` (but the key `skip`), read as JSON: the records
    releases/index.json is built from."""
    records = []
    for key in aws.list_keys(bucket, "releases/v"):
        if key == skip:
            continue
        path = work / f"bucket-{Path(key).name}"
        aws.get(bucket, key, path)
        records.append(json.loads(path.read_text()))
    return records


def check_index_buildable(aws, leg: Leg, planned_public: dict, work: Path) -> None:
    """The index this leg will write is built from the bucket's records and this leg's own, so build
    it now, before the first write: a junk object under releases/v, or a record of another region,
    would otherwise stop the leg after its artifacts were placed and before its index. A version the index
    leaves out (one before record.LISTED_FROM) would be published where no reader finds it."""
    if Version.parse(leg.version) < LISTED_FROM:
        raise PublishError(f"{leg.version} is older than {LISTED_FROM}, the first release the index lists: refusing before any write")
    try:
        others = bucket_records(aws, leg.public_bucket, work, skip=layout.record_key(leg.version))
        build_index(others + [planned_public], datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise PublishError(
            f"s3://{leg.public_bucket}/releases/index.json cannot be built from the records there and this one: "
            f"{type(e).__name__}: {e}: refusing before any write"
        ) from e


def update_index(aws, leg: Leg, work: Path) -> dict:
    """Rebuild releases/index.json and agents/latest from this bucket's records alone."""
    records = bucket_records(aws, leg.public_bucket, work)
    index = build_index(records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    idx = work / "index.json"
    idx.write_text(json.dumps(index, indent=2) + "\n")
    aws.put(leg.public_bucket, "releases/index.json", idx, "application/json")
    latest = work / "latest"
    latest.write_text(latest_version(index) + "\n")
    aws.put(leg.public_bucket, "agents/latest", latest, "text/plain; charset=utf-8")
    return index


def publish_leg(aws, leg: Leg, other_regions_records: list[dict] | None = None) -> dict:
    check_profile(aws, leg)
    sets = publish_sets(leg)
    # head cannot tell a missing bucket from a missing key, so read every bucket this leg writes
    # first: a mistyped or absent one stops the leg before anything is staged, signed or written.
    for s in sets:
        aws.list_keys(s.bucket, "releases/")
    aws.list_keys(leg.staging_bucket, f"{layout.STAGING_PREFIX}/{leg.version}/")
    # Every artifact's signing token, before anything is staged: an over-long one would otherwise stop
    # the leg after the artifacts ahead of it were signed and placed.
    for s in sets:
        for art in s.artifacts:
            signing_token(leg.version, leg.released_at, art.name, sha256(leg.builds[art.build_dir] / art.build_file))
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        stored: dict[str, dict | None] = {}
        for s in sets:
            planned_full = planned_record(leg, s.artifacts, s.with_assets, s.templates, s.label)
            planned = comparable(planned_full)
            stored[s.label] = existing_record(aws, s.bucket, leg.version, work)
            if stored[s.label] is not None:
                check_stored_record(leg, s, stored[s.label], planned)
            if s.label == "public":
                # The other regions' records are public ones: the private set has nothing to agree with.
                bad = disagreements(planned, other_regions_records or [])
                if bad:
                    raise PublishError("; ".join(bad))
                check_index_buildable(aws, leg, planned_full, work)
        entries = {s.label: place_set(aws, leg, s, work) for s in sets}
        records = {s.label: make_record(leg, entries[s.label], s.label) for s in sets}
        for s in sets:
            if stored[s.label] is not None and without_attempt(stored[s.label]) != without_attempt(records[s.label]):
                raise PublishError(
                    f"the stored record of {leg.version} in {s.bucket} does not describe what this leg placed: "
                    "a human resolves this (the release runbook, 'Resume and a partial publish')"
                )
        # The record says "complete in this region", so it is the last write before the index, and the
        # private record goes before the public one.
        for s in reversed(sets):
            if stored[s.label] is None:
                out = work / f"record-{s.label}.json"
                out.write_text(json.dumps(records[s.label], indent=2) + "\n")
                put_exact(aws, s.bucket, layout.record_key(leg.version), out, "application/json")
        update_index(aws, leg, work)
    return stored["public"] if stored["public"] is not None else records["public"]


def regular_file(build_dir: Path, name: str) -> Path:
    """build_dir/name, refused unless it is a regular file reached through no symlink: a link could
    be pointed elsewhere between this check and the leg's later reads, and a directory is no build."""
    path = Path(build_dir)
    for part in Path(name).parts:
        path = path / part
        if path.is_symlink():
            raise PublishError(f"{Path(build_dir) / name} is not a regular file: {path} is a symlink")
    if not path.is_file():
        raise PublishError(f"{path} is not a regular file")
    return path


def check_build(build_dir: Path, digest: str, expected: list[str]) -> None:
    """The downloaded build is the one the build job reported, file for file (spec 4.4): regular
    files only."""
    manifest = regular_file(build_dir, "build-manifest.json")
    if sha256(manifest) != digest:
        raise PublishError(f"{manifest} does not match the digest its build job reported")
    files = json.loads(manifest.read_text())["files"]
    if sorted(files) != sorted(expected):
        raise PublishError(
            f"{build_dir}: the build holds {sorted(set(files) ^ set(expected))} beyond or short of "
            "layout.expected_build_files at this commit"
        )
    for name, want in files.items():
        if sha256(regular_file(build_dir, name)) != want:
            raise PublishError(f"{build_dir}/{name} does not match its build manifest")


def other_records(make_aws, regions: list[str], here: str, artifacts_prefix: str, version: str) -> list[dict]:
    """The records of this version already published in the other regions. Each bucket is listed
    first, so a missing or mistyped one raises instead of reading as "no record yet"."""
    found = []
    for r in regions:
        if r == here:
            continue
        other = make_aws(r)
        bucket = f"{artifacts_prefix}-{r}"
        other.list_keys(bucket, "releases/")
        with tempfile.TemporaryDirectory() as tmp:
            got = existing_record(other, bucket, version, Path(tmp))
        if got:
            found.append(got)
    return found


def git_show(commit: str, path: str) -> str:
    return subprocess.run(["git", "-C", str(REPO), "show", f"{commit}:{path}"], check=True, capture_output=True, text=True, encoding="utf-8").stdout


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Publish one region's share of a release.")
    ap.add_argument("--region", required=True)
    ap.add_argument("--preflight", required=True, type=Path, help="preflight's outputs_json output, saved to a file")
    ap.add_argument("--agents-dir", required=True, type=Path)
    ap.add_argument("--agents-digest", required=True)
    ap.add_argument("--dashboard-dir", required=True, type=Path)
    ap.add_argument("--dashboard-digest", required=True)
    ap.add_argument("--profile", help="AWS CLI profile (break-glass only; CI uses its OIDC role)")
    ap.add_argument("--artifacts-prefix", default="opsybots-artifacts")
    ap.add_argument("--resource-prefix", default="opsybots")
    args = ap.parse_args(argv)

    pre = json.loads(args.preflight.read_text())
    if pre.get("dry_run") is not False:
        got = repr(pre["dry_run"]) if "dry_run" in pre else "<missing>"
        raise PublishError(f"preflight's dry_run is {got}, not false: a dry-run preflight cannot be published")
    if args.region not in pre["regions"]:
        raise PublishError(f"{args.region} is not one of this release's regions: {pre['regions']}")
    commit = os.environ.get("GITHUB_SHA") or subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    expected = layout.expected_build_files(REPO)
    check_build(args.agents_dir, args.agents_digest, expected["agents"])
    check_build(args.dashboard_dir, args.dashboard_digest, expected["dashboard"])

    profiles = json.loads(PROFILES_FILE.read_text())["release"]
    manifest = json.loads((REPO / "agents.manifest.json").read_text())
    signed = set(manifest.get("signedTemplates", []))
    versions = {r: p["profileVersionArn"] for r, p in profiles["regions"].items()}
    templates = {p: render_mod.render(p, git_show(commit, p), p in signed, manifest["homeRegions"], versions) for p in layout.published_templates(REPO, commit)}
    notes = notes_mod.parse(git_show(commit, f"docs/releases/{pre['version']}.md"))
    leg = Leg(
        version=pre["version"], region=args.region, regions=pre["regions"], commit=commit,
        released_at=pre["released_at"], line_first_released_on=pre["line_first_released_on"],
        kind=pre["kind"], advisories=pre["advisories"], notes_markdown=notes.body,
        run_id=int(os.environ["GITHUB_RUN_ID"]) if os.environ.get("GITHUB_RUN_ID") else None,
        run_attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]) if os.environ.get("GITHUB_RUN_ATTEMPT") else None,
        profile_name=profiles["profileName"], pinned=profiles["regions"][args.region],
        artifacts=layout.artifacts(REPO), builds={"agents": args.agents_dir, "dashboard": args.dashboard_dir},
        templates=templates,
        public_bucket=f"{args.artifacts_prefix}-{args.region}",
        staging_bucket=f"release-signing-{args.resource_prefix}-staging-{args.region}",
        private_bucket=f"release-signing-{args.resource_prefix}-private-releases",
    )
    aws = Aws(args.region, args.profile)
    others = other_records(lambda r: Aws(r, args.profile), pre["regions"], args.region, args.artifacts_prefix, pre["version"])
    rec = publish_leg(aws, leg, others)
    print(f"published {rec['version']} in {args.region}: {len(rec['artifacts'])} artifacts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
