# SPDX-License-Identifier: Apache-2.0
"""Load-check the dashboard's jobs zip (customer-edition release engineering spec 4.4).

The zip must hold each handler of the shared list as <handler>.js exporting a callable `handler`,
drizzle/ with at least one migration and meta/_journal.json (the migrator's journal, which it cannot
run without), opsybots-assets.json at its root listing every file under assets/ with its sha256
(customer-edition install package spec 4.7), and release-tag holding exactly the release's version,
so a zip says which release it is.
Each bundle is required from an unpacked copy, as Lambda would:
requiring defines functions only, it invokes nothing
(tools/dashboard/scripts/lambda-jobs.bundle.test.ts says the same of the bundles it builds).

    python3 tools/release/jobs_zip.py <jobs.zip> <vX.Y.Z> <handler> [<handler> ...]
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import source_maps  # noqa: E402
from zipwriter import extract_zip  # noqa: E402

REQUIRE = 'const m = require(process.argv[1]); if (typeof m.handler !== "function") { console.error("no handler function"); process.exit(1); }'
LOAD_TIMEOUT_SECONDS = 60
MANIFEST = "opsybots-assets.json"
JOURNAL = "drizzle/meta/_journal.json"


def _safe(path: str) -> bool:
    """A relative path that stays under assets/: what the install's isSafeAssetPath accepts."""
    if not path or path.startswith("/") or "\\" in path or "\0" in path:
        return False
    return all(seg not in ("", ".", "..") for seg in path.split("/"))


def asset_problems(zf: zipfile.ZipFile, names: set[str]) -> list[str]:
    """The assets the install copies from this zip: every manifest entry present under assets/ with
    its sha256, nothing under assets/ unlisted, and some hashed build output."""
    if MANIFEST not in names:
        return [f"{MANIFEST} is missing"]
    try:
        doc = json.loads(zf.read(MANIFEST))
        entries = doc["assets"] if doc.get("schema") == 1 else None
    except (ValueError, KeyError, TypeError, AttributeError):
        entries = None
    if not isinstance(entries, list):
        return [f"{MANIFEST} is not a schema 1 asset manifest"]
    out: list[str] = []
    listed: set[str] = set()
    for entry in entries:
        path = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(path, str) or not _safe(path):
            out.append(f"{MANIFEST} names an unsafe path: {path!r}")
            continue
        name = f"assets/{path}"
        listed.add(name)
        if name not in names:
            out.append(f"{name} is listed but missing")
        elif hashlib.sha256(zf.read(name)).hexdigest() != entry.get("sha256"):
            out.append(f"{name} does not match its sha256")
    for name in sorted(names):
        if name.startswith("assets/") and not name.endswith("/") and name not in listed:
            out.append(f"{name} is not in {MANIFEST}")
    if not any(n.startswith("assets/_next/static/") for n in listed):
        out.append("assets/_next/static holds no listed file")
    return out


def problems(zip_path: Path, version: str, handlers: list[str], timeout: float = LOAD_TIMEOUT_SECONDS) -> list[str]:
    """Every way the zip is wrong. A bundle that keeps the event loop alive after it loads (a timer, an
    open socket) would hang the build, so each load gets `timeout` seconds and a bundle still running
    then is a problem."""
    out = []
    with zipfile.ZipFile(zip_path) as zf:
        names = set(zf.namelist())
        tag = zf.read("release-tag").decode() if "release-tag" in names else None
        assets_out = asset_problems(zf, names)
        maps_out = source_maps.problems(zf, "jobs.zip")
    if tag != version:
        out.append(f"release-tag is {tag!r}, not {version!r}")
    if not any(n.startswith("drizzle/") and n.endswith(".sql") for n in names):
        out.append("drizzle/ holds no migration")
    if JOURNAL not in names:
        out.append(f"{JOURNAL} is missing")
    out += assets_out
    out += maps_out
    with tempfile.TemporaryDirectory() as tmp:
        extract_zip(zip_path, Path(tmp))
        for h in handlers:
            path = Path(tmp) / f"{h}.js"
            if not path.is_file():
                out.append(f"{h}.js is missing")
                continue
            try:
                proc = subprocess.run(["node", "-e", REQUIRE, str(path)], capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                out.append(f"{h}.js does not load: no exit within {timeout}s")
                continue
            if proc.returncode != 0:
                out.append(f"{h}.js does not load: {(proc.stderr or proc.stdout).strip().splitlines()[-1:]}")
    return out


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: jobs_zip.py <jobs.zip> <vX.Y.Z> <handler> [<handler> ...]", file=sys.stderr)
        return 2
    found = problems(Path(argv[0]), argv[1], argv[2:])
    for p in found:
        print(f"::error::jobs zip: {p}")
    if not found:
        print(f"jobs.zip: {', '.join(argv[2:])} load; release-tag {argv[1]}")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
