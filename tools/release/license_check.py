# SPDX-License-Identifier: Apache-2.0
"""Every zip a release build wrote carries the repository's LICENSE at its root, byte for byte, and every
SBOM beside them names its SPDX id as the root component's licence (open source v2 design, section 5).
build-inside.sh runs it before layout.py writes the manifest.

The three dashboard zips (web.zip, web-assets.zip and jobs.zip, at the out dir's root, where the dashboard
target writes them: a functions/jobs.zip is no dashboard zip) also carry THIRD-PARTY-NOTICES (notices.py),
the same bytes in each: a dashboard zip without one is refused, and so is each one whose copy differs from
the copy most of them carry (every one, when no copy is carried by most). No other zip may carry one: it
lists the dashboard's packages.

    license_check.py <out-dir>
"""

from __future__ import annotations

import json
import sys
import zipfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import license as license_terms  # noqa: E402
from notices import NOTICES  # noqa: E402

DASHBOARD_ZIPS = ("web.zip", "web-assets.zip", "jobs.zip")  # paths relative to the out dir


def _notices_differ(copies: dict[str, bytes]) -> list[str]:
    """The dashboard zips (relative path -> their THIRD-PARTY-NOTICES) whose copy is not the one most of
    them carry; every one when no copy is carried by most."""
    if len(set(copies.values())) <= 1:
        return []
    data, count = Counter(copies.values()).most_common(1)[0]
    majority = data if count * 2 > len(copies) else None
    return [f"{rel}: its {NOTICES} differs from the other dashboard zips'" for rel, d in sorted(copies.items()) if d != majority]


def problems(out_dir: Path, licence: bytes) -> list[str]:
    """What is wrong under `out_dir`, one line each; empty when all is well. Every zip is compared byte for
    byte with `licence`, and every SBOM's root with the id license.py reads from the repository's LICENSE."""
    zips = sorted(out_dir.rglob("*.zip"))
    if not zips:
        return [f"{out_dir}: no zip to check"]
    found = []
    notices: dict[str, bytes] = {}
    for z in zips:
        rel = z.relative_to(out_dir).as_posix()
        dashboard = rel in DASHBOARD_ZIPS
        with zipfile.ZipFile(z) as zf:
            names = zf.namelist()
            if "LICENSE" not in names:
                found.append(f"{rel}: no LICENSE at its root")
            elif zf.read("LICENSE") != licence:
                found.append(f"{rel}: its LICENSE is not the repository's")
            if dashboard and NOTICES in names:
                notices[rel] = zf.read(NOTICES)
            elif dashboard:
                found.append(f"{rel}: no {NOTICES} at its root")
            elif NOTICES in names:
                found.append(f"{rel}: carries a {NOTICES}, which only the dashboard's zips do")
    found += _notices_differ(notices)
    want = license_terms.product_spdx()
    for s in sorted(out_dir.rglob("*.cdx.json")):
        rel = s.relative_to(out_dir).as_posix()
        licenses = ((json.loads(s.read_text()).get("metadata") or {}).get("component") or {}).get("licenses")
        if not licenses:
            found.append(f"{rel}: its root states no licence")
            continue
        first = licenses[0] if isinstance(licenses, list) else None
        got = first.get("expression") if isinstance(first, dict) else None
        if got is None:
            # CycloneDX allows {"license": {"id": ...}} too, but this tool's SBOMs write the expression.
            found.append(f"{rel}: its root licence is not stated as an SPDX expression")
        elif got != want:
            found.append(f"{rel}: its root licence is {got}, not {want}")
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: license_check.py <out-dir>", file=sys.stderr)
        return 2
    found = problems(Path(argv[0]), license_terms.LICENSE_PATH.read_bytes())
    for p in found:
        print(f"::error::licence: {p}")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
