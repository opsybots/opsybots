# SPDX-License-Identifier: BUSL-1.1
"""What a public GitHub Release carries beside its notes (customer-edition G spec 4.8 rule 4, 12.3 A9):
every home region's release record, named vX.Y.Z.<region>.json because each region's signed zips
differ, and the SBOM of each artifact this repository builds that the public us-east-1 record lists
(PUBLIC_SOURCE_KINDS: the agents and the template functions), each checked against the record's hash
before it is written. The Release carries what this repository builds: the dashboard's source is not in
the public repository, so its SBOMs stay in the buckets, where the records list them. The records stay
whole, and every artifact entry in them is still validated, dashboard ones included. The zips stay in
the buckets, where their per-region signatures live. An SBOM beside a missing, unknown or unsigned kind
stops the run too: it is never skipped without a word.

    release_assets.py --version vX.Y.Z --out <dir>

A record is written with the bytes the bucket served, so an asset's sha256 is the bucket object's.
The tool fails closed: a region whose record cannot be fetched, a record that is not the right
version or is malformed, an SBOM that cannot be fetched or does not match its hash, or an output
directory that already holds files stops the run with exit 1 (2 for a bad argument) before anything
is written, and a write that fails part-way takes back what it wrote.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Callable

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import layout  # noqa: E402
from record import SIGNED_KINDS  # noqa: E402
from verify_public import fetch as fetch_bytes  # noqa: E402  (a transient failure is retried, any other raises)
from verify_public import region_root  # noqa: E402
from versions import is_canonical  # noqa: E402

REPO = HERE.parents[1]
PREFIX = "opsybots-artifacts"
SBOM_REGION = "us-east-1"  # the SBOMs are listed by, and fetched from, the public us-east-1 record
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")  # an artifact name becomes a file name: no separator, no dot-dot
SHA256 = re.compile(r"[0-9a-f]{64}")
PUBLIC_SOURCE_KINDS = ("agent", "function")  # the artifact kinds this repository builds: their SBOMs ride a Release


class AssetError(RuntimeError):
    pass


def _short(value: object) -> str:
    return repr(value)[:100]


def check_record(version: str, region: str, rec: object) -> dict:
    """`rec` as region's record of `version`, or AssetError: what a bucket serves is data."""
    if not isinstance(rec, dict):
        raise AssetError(f"{region}: the record is not a JSON object")
    if rec.get("version") != version:
        raise AssetError(f"{region}: the record names {_short(rec.get('version'))}, not {version}")
    if rec.get("region") != region:
        raise AssetError(f"{region}: the record names the region {_short(rec.get('region'))}")
    if not isinstance(rec.get("artifacts"), list):
        raise AssetError(f"{region}: the record has no artifacts list")
    return rec


def sbom_entries(version: str, rec: dict) -> list[tuple[str, str, str, str]]:
    """(artifact name, kind, bucket key, sha256) for each SBOM `rec` lists, every field checked: the key
    becomes part of a URL and the name part of a file name. Every artifact is checked, whatever its kind;
    `plan_assets` chooses which SBOMs a Release attaches."""
    key_ok = re.compile(rf"[a-z]+/{re.escape(version)}/[A-Za-z0-9][A-Za-z0-9._-]*\.cdx\.json")
    found: list[tuple[str, str, str, str]] = []
    seen: set[str] = set()
    for art in rec["artifacts"]:
        if not isinstance(art, dict) or not isinstance(art.get("name"), str):
            raise AssetError(f"{SBOM_REGION}: an artifact in the record is not an object with a name: {_short(art)}")
        name = art["name"]
        if name in seen:
            raise AssetError(f"{SBOM_REGION}: the record lists the artifact {name} twice")
        seen.add(name)
        if "sbom" not in art:
            if art.get("kind") in SIGNED_KINDS:
                raise AssetError(f"{name}: a signed artifact of the {SBOM_REGION} record lists no SBOM")
            continue
        if art.get("kind") not in SIGNED_KINDS:  # an SBOM is recorded only for a signed artifact; a Release must not drop one unannounced
            raise AssetError(f"{name}: an artifact with an sbom has the kind {_short(art.get('kind'))}, not a signed kind")
        sbom = art["sbom"]
        if not NAME.fullmatch(name):
            raise AssetError(f"{SBOM_REGION}: {_short(name)} cannot be a file name")
        if not isinstance(sbom, dict) or not isinstance(sbom.get("key"), str) or not isinstance(sbom.get("sha256"), str):
            raise AssetError(f"{name}: its sbom is not an object with a key and a sha256")
        if not key_ok.fullmatch(sbom["key"]):
            raise AssetError(f"{name}: its sbom key {_short(sbom['key'])} is not a {version} SBOM key")
        if not SHA256.fullmatch(sbom["sha256"]):
            raise AssetError(f"{name}: its sbom sha256 {_short(sbom['sha256'])} is not a lowercase sha256")
        found.append((name, art.get("kind"), sbom["key"], sbom["sha256"]))
    return found


def plan_assets(version: str, records: dict[str, dict]) -> list[tuple[str, str, str | None]]:
    """(file name, bucket key, expected sha256 or None) for each asset: every region's record, then the SBOM
    of each artifact of a PUBLIC_SOURCE_KINDS kind the us-east-1 record lists. A record has no expected
    hash: it is what its bucket serves. Every SBOM entry is validated, attached or not."""
    for region, rec in records.items():
        check_record(version, region, rec)
    if SBOM_REGION not in records:
        raise AssetError(f"no {SBOM_REGION} record: the SBOMs are listed there")
    plan: list[tuple[str, str, str | None]] = [(f"{version}.{region}.json", layout.record_key(version), None) for region in sorted(records)]
    plan += [(f"{name}.cdx.json", key, sha) for name, kind, key, sha in sbom_entries(version, records[SBOM_REGION]) if kind in PUBLIC_SOURCE_KINDS]
    names = [name.lower() for name, _, _ in plan]  # lower-cased: macOS and Windows would write "A1" and "a1" to one file
    if len(names) != len(set(names)):
        raise AssetError(f"two assets would share a file name: {sorted({n for n in names if names.count(n) > 1})}")
    return plan


def write_assets(version: str, raw_records: dict[str, bytes], out: Path, fetch: Callable[[str], bytes]) -> list[Path]:
    """Write the assets into `out`: each record as the bytes in `raw_records` (the bucket's own), each SBOM
    as fetched and checked. Everything is checked before the first byte is written, `out` must be absent
    or empty, and a failed write removes what it wrote."""
    out = Path(out)
    records: dict[str, dict] = {}
    for region, body in raw_records.items():
        try:
            records[region] = json.loads(body)
        except ValueError as e:  # a bad JSON document, or bytes that are not UTF-8
            raise AssetError(f"{region}: the record is not JSON: {e}") from e
    plan = plan_assets(version, records)
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise AssetError(f"{out} must be an empty directory or not exist yet")
    record_file = {f"{version}.{region}.json": region for region in records}
    files: list[tuple[str, bytes]] = []
    for name, key, sha in plan:
        if sha is None:
            files.append((name, raw_records[record_file[name]]))
            continue
        url = f"{region_root(PREFIX, SBOM_REGION)}/{key}"
        try:
            body = fetch(url)
        except Exception as e:  # noqa: BLE001  (the fetcher is injected: any failure is this asset's)
            raise AssetError(f"{name}: cannot fetch {url}: {e}") from e
        got = hashlib.sha256(body).hexdigest()
        if got != sha:
            raise AssetError(f"{name}: fetched {got}, the record says {sha}")
        files.append((name, body))
    created = not out.exists()
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    try:
        for name, body in files:
            written.append(out / name)  # before the write: a half-written file is taken back too
            (out / name).write_bytes(body)
    except OSError as e:
        for path in written:
            path.unlink(missing_ok=True)
        if created:
            out.rmdir()
        raise AssetError(f"cannot write {out}: {e}") from e
    return written


def fetch_records(version: str, regions: list[str], fetch: Callable[[str], bytes]) -> dict[str, bytes]:
    """Each region's record, as the bytes its bucket served."""
    raw: dict[str, bytes] = {}
    for region in regions:
        url = f"{region_root(PREFIX, region)}/{layout.record_key(version)}"
        try:
            raw[region] = fetch(url)
        except Exception as e:  # noqa: BLE001  (a missing key, a 403 and a dropped connection all stop the run)
            raise AssetError(f"{region}: cannot fetch the record {url}: {e}") from e
    return raw


def home_regions(repo: Path) -> list[str]:
    regions = json.loads((Path(repo) / "agents.manifest.json").read_text()).get("homeRegions")
    if not isinstance(regions, list) or not regions or not all(isinstance(r, str) for r in regions):
        raise AssetError("agents.manifest.json has no homeRegions list")
    return regions


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", required=True)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    if not is_canonical(args.version):
        print(f"release_assets: {args.version} is not a canonical vX.Y.Z", file=sys.stderr)
        return 2
    try:
        raw = fetch_records(args.version, home_regions(REPO), fetch_bytes)
        written = write_assets(args.version, raw, args.out, fetch_bytes)
    except (AssetError, OSError, ValueError) as e:  # ValueError: a manifest that is not JSON
        print(f"release_assets: {e}", file=sys.stderr)
        return 1
    for p in written:
        print(p)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
