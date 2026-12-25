# SPDX-License-Identifier: Apache-2.0
"""Check a release from the outside (customer-edition release engineering spec 4.4, verify-public).

With no credentials at all, as a customer would: for every home region, read the release's record
and index over public HTTPS, then GET every public object the record names and compare it with the
record's hash (the signed zip, the unsigned zip, the .zip.sha256 sidecar, the SBOM, each template),
GET each agent's deps sidecar and agents/latest, and check the regions' records agree
(record.disagreements). A transient fetch failure is retried; a missing or wrong object, and a
certificate that does not verify, are not.

    python3 tools/release/verify_public.py --version vX.Y.Z
"""

from __future__ import annotations

import argparse
import hashlib
import json
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import layout  # noqa: E402
import record  # noqa: E402
from versions import Version, is_canonical  # noqa: E402

REPO = HERE.parents[1]
ATTEMPTS = 3  # a transient fetch failure is tried this many times in all
REQUIRED = ("name", "kind", "key", "sha256", "unsignedSha256")  # every artifact a record lists carries these


def _transient(e: Exception) -> bool:
    """A failure a retry can fix: a timeout, a connection or TLS error, HTTP 429 or 5xx. A certificate
    that does not verify is not one, bare or wrapped in the URLError urlopen raises."""
    if isinstance(e, ssl.SSLCertVerificationError) or isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
        return False
    if isinstance(e, urllib.error.HTTPError):
        return e.code == 429 or e.code >= 500
    return isinstance(e, (urllib.error.URLError, TimeoutError, ConnectionError, ssl.SSLError))


def fetch(url: str, sleep=time.sleep) -> bytes:
    """GET `url`. A transient failure is tried ATTEMPTS times in all, sleeping 2 s and then 4 s; any
    other failure, a 403 or a 404 included, raises at once (a missing key is not a glitch)."""
    for attempt in range(ATTEMPTS):
        try:
            with urllib.request.urlopen(url, timeout=120) as resp:
                return resp.read()
        except Exception as e:
            if attempt == ATTEMPTS - 1 or not _transient(e):
                raise
            sleep(2 * 2**attempt)


def _region(get, base: str, version: str) -> tuple[list[str], dict | None]:
    """Problems with `version` as published at `base`, and the record when it is sound enough to compare
    with the other regions' records (else None). What a bucket serves is data: nothing here raises."""
    problems: list[str] = []
    try:
        rec = json.loads(get(f"{base}/{layout.record_key(version)}"))
        index = json.loads(get(f"{base}/releases/index.json"))
    except Exception as e:  # a 403 is how a public-read bucket says "no such key"
        return [f"{base}: cannot read the record or the index: {e}"], None
    if not isinstance(rec, dict):
        return [f"{base}: the record is not a JSON object"], None
    if rec.get("version") != version:
        return [f"{base}: the record names {rec.get('version')!r}, not {version}"], None
    if not isinstance(index, dict) or not isinstance(index.get("releases"), list):
        problems.append(f"{base}: releases/index.json is not an object with a releases list")
        releases = []
    else:
        releases = index["releases"]
    listed: list[str] = []
    for r in releases:
        if isinstance(r, dict) and isinstance(r.get("version"), str):
            listed.append(r["version"])
        else:
            problems.append(f"{base}: releases/index.json has a malformed entry: {repr(r)[:100]}")
    if version not in listed:
        problems.append(f"{base}: releases/index.json does not list {version}")
    if rec.get("bucket") != "public":
        problems.append(f"{base}: the record says bucket {rec.get('bucket')}")

    arts = rec.get("artifacts")
    if not isinstance(arts, list) or not arts:
        problems.append(f"{base}: the record lists no artifacts (missing, not a list, or empty)")
        arts = []
    sound = bool(arts) and all(isinstance(a, dict) and all(k in a for k in REQUIRED) for a in arts)

    def check(key: str, want: str, what: str) -> None:
        try:
            got = hashlib.sha256(get(f"{base}/{key}")).hexdigest()
        except Exception as e:
            problems.append(f"{base}/{key}: {e}")
            return
        if got != want:
            problems.append(f"{base}/{key}: {what} hash {got} != the record's {want}")

    for art in arts:
        if not isinstance(art, dict) or not all(k in art for k in REQUIRED):
            problems.append(f"{base}: an artifact entry lacks one of {', '.join(REQUIRED)}: {repr(art)[:100]}")
            continue
        check(art["key"], art["sha256"], art["kind"])
        if art["kind"] in record.SIGNED_KINDS:
            for field in ("unsignedKey", "sbom", "signingJobId"):
                if field not in art:
                    problems.append(f"{base}: signed artifact {art['name']} lacks {field}")
        if "unsignedKey" in art:
            check(art["unsignedKey"], art["unsignedSha256"], "unsigned zip")
            sidecar_key = art["key"] + ".sha256"
            try:
                sidecar = get(f"{base}/{sidecar_key}").decode("utf-8", errors="replace")
                if sidecar != f"{art['sha256']}  {Path(art['key']).name}\n":
                    problems.append(f"{base}/{sidecar_key} does not name the signed zip's hash: it says {sidecar[:100]!r}")
            except Exception as e:
                problems.append(f"{base}/{sidecar_key}: {e}")
        if "sbom" in art:
            sbom = art["sbom"]
            if isinstance(sbom, dict) and "key" in sbom and "sha256" in sbom:
                check(sbom["key"], sbom["sha256"], "SBOM")
            else:
                problems.append(f"{base}: artifact {art['name']} has a malformed sbom: {repr(sbom)[:100]}")
        if art["kind"] == "agent":
            deps_key = art["key"].removesuffix(".zip") + ".zip.deps.txt"
            try:
                get(f"{base}/{deps_key}")
            except Exception as e:
                problems.append(f"{base}/{deps_key}: {e}")

    try:
        latest = get(f"{base}/agents/latest").decode("utf-8", errors="replace").strip()
    except Exception as e:
        problems.append(f"{base}/agents/latest: {e}")
    else:
        top = max((Version.parse(v) for v in listed if is_canonical(v)), default=None)
        if top is None or not is_canonical(latest) or Version.parse(latest) != top:
            problems.append(f"{base}/agents/latest says {latest[:100]!r}, not the highest version the index lists ({top or 'none'})")
    return problems, (rec if sound else None)


def verify_region(get, base: str, version: str) -> list[str]:
    """Problems with `version` as published at `base` (a bucket's HTTPS root); empty means good."""
    return _region(get, base, version)[0]


def region_root(prefix: str, region: str) -> str:
    return f"https://{prefix}-{region}.s3.{region}.amazonaws.com"


def verify_release(get, regions: list[str], version: str, agent_ids: list[str], prefix: str) -> list[str]:
    """Problems with `version` across `regions`: each region's own problems, every agent id present as an
    agent artifact of each record, and the records agreeing (record.disagreements). Each record is fetched once."""
    if not regions:
        return ["no regions to verify: refusing to pass a release that no region was checked in"]
    problems: list[str] = []
    sound: list[tuple[str, dict]] = []
    for r in regions:
        base = region_root(prefix, r)
        got, rec = _region(get, base, version)
        problems += got
        if rec is None:
            continue
        agents = {a["name"] for a in rec["artifacts"] if a["kind"] == "agent"}
        missing = [i for i in agent_ids if i not in agents]
        if missing:
            problems.append(f"{base}: the record has no agent artifact for {missing}")
        sound.append((base, rec))
    if sound:
        problems += record.disagreements(sound[0][1], [rec for _, rec in sound[1:]])
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check a published release over public HTTPS.")
    ap.add_argument("--version", required=True)
    ap.add_argument("--artifacts-prefix", default="opsybots-artifacts")
    args = ap.parse_args(argv)
    regions = json.loads((REPO / "agents.manifest.json").read_text())["homeRegions"]
    problems = verify_release(fetch, regions, args.version, layout.agent_ids(REPO), args.artifacts_prefix)
    for p in problems:
        print(f"FAIL {p}", file=sys.stderr)
    print(f"verified {args.version} in {len(regions)} regions: {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
