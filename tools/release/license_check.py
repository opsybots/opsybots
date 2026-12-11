# SPDX-License-Identifier: BUSL-1.1
"""Every zip a release build wrote carries a LICENSE at its root, byte for byte, and every SBOM beside
them names its own artifact's SPDX id as its root component's licence (customer-edition G spec 4.6,
4.7, 12.7). build-inside.sh runs it before layout.py writes the manifest.

The dashboard is proprietary and the agents are BSL, so two files are compared with. The three dashboard
zips (web.zip, web-assets.zip and jobs.zip, at the out dir's root, where the dashboard target writes
them: a functions/jobs.zip is no dashboard zip) must hold the dashboard's own LICENSE; every other zip
(the agents and the template functions) must hold the repository's. The SBOMs are told apart the same
way, by their path relative to the out dir: a dashboard zip's SBOM (web.zip.cdx.json, jobs.zip.cdx.json)
must name the id of the dashboard's LICENSE (LicenseRef-Opsybots-Commercial), every other SBOM the id of
the repository's (BUSL-1.1). Without a dashboard LICENSE to read, a dashboard SBOM is refused, as a
dashboard zip is.

The dashboard zips also carry THIRD-PARTY-NOTICES (notices.py), the same bytes in each: a dashboard zip
without one is refused, and so is each one whose copy differs from the copy most of them carry (every
one, when no copy is carried by most). No other zip may carry one: it lists the dashboard's packages.

    license_check.py <out-dir>
"""

from __future__ import annotations

import json
import sys
import zipfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
import license as license_terms  # noqa: E402
from notices import NOTICES  # noqa: E402

DASHBOARD_ZIPS = ("web.zip", "web-assets.zip", "jobs.zip")  # paths relative to the out dir
DASHBOARD_SBOMS = tuple(f"{z}.cdx.json" for z in DASHBOARD_ZIPS)


def _notices_differ(copies: dict[str, bytes]) -> list[str]:
    """The dashboard zips (relative path -> their THIRD-PARTY-NOTICES) whose copy is not the one most of
    them carry; every one when no copy is carried by most."""
    if len(set(copies.values())) <= 1:
        return []
    data, count = Counter(copies.values()).most_common(1)[0]
    majority = data if count * 2 > len(copies) else None
    return [f"{rel}: its {NOTICES} differs from the other dashboard zips'" for rel, d in sorted(copies.items()) if d != majority]


def problems(out_dir: Path, licence: bytes, dashboard_licence: bytes | None = None) -> list[str]:
    """What is wrong under `out_dir`, one line each; empty when all is well. The three DASHBOARD_ZIPS are
    compared byte for byte with `dashboard_licence`, every other zip with `licence`. A dashboard zip is
    refused when `dashboard_licence` is None (the dashboard's LICENSE was not on disk), never passed. The
    dashboard zips' THIRD-PARTY-NOTICES are compared with each other (module docstring). The SBOMs name
    SPDX ids, not bytes: a dashboard SBOM is compared with the id license.py reads from
    `dashboard_licence`, and is refused when that is None, as a dashboard zip is; every other SBOM with
    the id of the repository's own LICENSE, not of `licence`, which is only bytes."""
    zips = sorted(out_dir.rglob("*.zip"))
    if not zips:
        return [f"{out_dir}: no zip to check"]
    found = []
    notices: dict[str, bytes] = {}
    for z in zips:
        rel = z.relative_to(out_dir).as_posix()
        dashboard = rel in DASHBOARD_ZIPS
        if dashboard:
            want_bytes, whose = dashboard_licence, "the dashboard's"
        else:
            want_bytes, whose = licence, "the repository's"
        with zipfile.ZipFile(z) as zf:
            names = zf.namelist()
            if "LICENSE" not in names:
                found.append(f"{rel}: no LICENSE at its root")
            elif want_bytes is None:
                found.append(f"{rel}: there is no dashboard LICENSE to compare it with")
            elif zf.read("LICENSE") != want_bytes:
                found.append(f"{rel}: its LICENSE is not {whose}")
            if dashboard and NOTICES in names:
                notices[rel] = zf.read(NOTICES)
            elif dashboard:
                found.append(f"{rel}: no {NOTICES} at its root")
            elif NOTICES in names:
                found.append(f"{rel}: carries a {NOTICES}, which only the dashboard's zips do")
    found += _notices_differ(notices)
    want = license_terms.spdx_id((REPO / "LICENSE").read_text())
    dashboard_want, dashboard_why = None, "there is no dashboard LICENSE to compare it with"
    if dashboard_licence is not None:
        try:
            dashboard_want = license_terms.dashboard_spdx_id(dashboard_licence.decode())
        except (UnicodeDecodeError, license_terms.LicenseError) as e:
            dashboard_why = f"the dashboard LICENSE cannot be compared with it: {e}"
    for s in sorted(out_dir.rglob("*.cdx.json")):
        rel = s.relative_to(out_dir).as_posix()
        expected, why = (dashboard_want, dashboard_why) if rel in DASHBOARD_SBOMS else (want, "")
        licenses = ((json.loads(s.read_text()).get("metadata") or {}).get("component") or {}).get("licenses")
        if not licenses:
            found.append(f"{rel}: its root states no licence")
            continue
        first = licenses[0] if isinstance(licenses, list) else None
        got = first.get("expression") if isinstance(first, dict) else None
        if got is None:
            # CycloneDX allows {"license": {"id": ...}} too, but this tool's SBOMs write the expression.
            found.append(f"{rel}: its root licence is not stated as an SPDX expression")
        elif expected is None:
            found.append(f"{rel}: {why}")
        elif got != expected:
            found.append(f"{rel}: its root licence is {got}, not {expected}")
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: license_check.py <out-dir>", file=sys.stderr)
        return 2
    # A tree without the dashboard (the public one) has no such file and builds the agents only: its
    # absence is passed on as None, which refuses a dashboard zip or SBOM rather than comparing it with nothing.
    dashboard_path = license_terms.DASHBOARD_LICENSE_PATH
    dashboard = dashboard_path.read_bytes() if dashboard_path.is_file() else None
    found = problems(Path(argv[0]), (REPO / "LICENSE").read_bytes(), dashboard)
    for p in found:
        print(f"::error::licence: {p}")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
