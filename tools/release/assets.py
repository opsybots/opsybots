# SPDX-License-Identifier: Apache-2.0
"""The dashboard's static asset rules (customer-edition release engineering spec 4.4, C spec section 5).

- Every file needs a Content-Type from this table. Under `X-Content-Type-Options: nosniff` a browser
  refuses a script or stylesheet served with the wrong type, so an unknown extension stops the build
  instead of guessing.
- Hashed build output under `_next/static/` is immutable; everything else is revalidated.
- Only `_next/static`, `brand`, `BUILD_ID` and `.gitkeep` may sit at the top of the assets: anything
  else is a new public file with no route to it.

The customer build records every asset in `opsybots-assets.json` at the root of web.zip, which E's
asset copy checks each file against and takes each object's headers from.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import sys
from pathlib import Path

# (patterns, Content-Type), matched against the path relative to the assets directory in this
# order, as bash `case` matches: `*` crosses `/`, and BUILD_ID and .gitkeep match only at the top.
CONTENT_TYPES: list[tuple[tuple[str, ...], str]] = [
    (("*.js", "*.mjs"), "text/javascript; charset=utf-8"),
    (("*.css",), "text/css; charset=utf-8"),
    (("*.json", "*.map"), "application/json"),
    (("*.png",), "image/png"),
    (("*.jpg", "*.jpeg"), "image/jpeg"),
    (("*.gif",), "image/gif"),
    (("*.webp",), "image/webp"),
    (("*.avif",), "image/avif"),
    (("*.svg",), "image/svg+xml"),
    (("*.ico",), "image/x-icon"),
    (("*.woff2",), "font/woff2"),
    (("*.woff",), "font/woff"),
    (("*.txt", "BUILD_ID", ".gitkeep"), "text/plain; charset=utf-8"),
    (("*.webmanifest",), "application/manifest+json"),
]

IMMUTABLE = "public,max-age=31536000,immutable"
REVALIDATE = "public,max-age=0,s-maxage=31536000,must-revalidate"

ALLOWED_TOP = {"_next", "brand", "BUILD_ID", ".gitkeep"}
ALLOWED_UNDER_NEXT = {"static"}


def content_type_for(rel: str) -> str | None:
    for patterns, ctype in CONTENT_TYPES:
        if any(fnmatch.fnmatchcase(rel, p) for p in patterns):
            return ctype
    return None


def cache_control_for(rel: str) -> str:
    return IMMUTABLE if rel.startswith("_next/static/") else REVALIDATE


def check_assets(assets: Path) -> list[str]:
    """Problems that stop the build: anything but regular files and directories, a top-level
    entry with no route, a file type with no Content-Type, or no hashed build output at all."""
    assets = Path(assets)
    problems: list[str] = []
    if not assets.is_dir():
        return [f"no {assets}"]
    for path in sorted(assets.rglob("*")):
        rel = path.relative_to(assets).as_posix()
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            problems.append(f"assets/{rel} is not a regular file or a directory")
    for path in sorted(assets.iterdir()):
        if path.name not in ALLOWED_TOP:
            problems.append(f"assets/{path.name} has no route, so it would 404: move it under brand/")
    next_dir = assets / "_next"
    if next_dir.is_dir():
        for path in sorted(next_dir.iterdir()):
            if path.name not in ALLOWED_UNDER_NEXT:
                problems.append(f"assets/_next/{path.name} has no route, so it would 404")
    files = [p for p in sorted(assets.rglob("*")) if p.is_file() and not p.is_symlink()]
    for path in files:
        rel = path.relative_to(assets).as_posix()
        if content_type_for(rel) is None:
            problems.append(f"assets/{rel}: no Content-Type for this file type")
    if not any(p.relative_to(assets).as_posix().startswith("_next/static/") for p in files):
        problems.append("assets/_next/static holds no files")
    return problems


def asset_manifest(assets: Path) -> list[dict]:
    """Every asset's path, sha256, Content-Type and Cache-Control, sorted by path."""
    assets = Path(assets)
    out = []
    for path in sorted((p for p in assets.rglob("*") if p.is_file() and not p.is_symlink()), key=lambda p: p.relative_to(assets).as_posix()):
        rel = path.relative_to(assets).as_posix()
        out.append(
            {
                "path": rel,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "contentType": content_type_for(rel),
                "cacheControl": cache_control_for(rel),
            }
        )
    return out


def manifest_json(assets: Path) -> bytes:
    return (json.dumps({"schema": 1, "assets": asset_manifest(assets)}, indent=2) + "\n").encode()


def main(argv: list[str]) -> int:
    """python3 tools/release/assets.py manifest <assets dir> <out file>: write manifest_json, for
    build-inside.sh's jobs stage (customer-edition install package spec 4.7)."""
    if len(argv) != 3 or argv[0] != "manifest":
        print("usage: assets.py manifest <assets dir> <out file>", file=sys.stderr)
        return 2
    Path(argv[2]).write_bytes(manifest_json(Path(argv[1])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
