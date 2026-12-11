# SPDX-License-Identifier: BUSL-1.1
"""The product's licence as the release tooling reads it (customer-edition G spec 4.6, 4.7).

One reading of the committed LICENSE for preflight's R8, the SBOMs and the release records, so
none of them can disagree with the file a customer receives.

    spdx_id(LICENSE text)          BUSL-1.1 or Apache-2.0, from the first non-empty line; anything else refuses
    change_date(released_on)       released_on plus CHANGE_AFTER_YEARS, 29 February becoming 28 February
    record_license(...)            a release record's `license` object, or None for an Apache release
    dashboard_spdx_id(LICENSE)     the dashboard's own id, from the first non-empty line of
                                   tools/dashboard/LICENSE; any title not in DASHBOARD_TITLES refuses
    read_dashboard(repo)           {"spdx": ...} or {"error": ...} for tools/dashboard/LICENSE, for preflight's R8b
    artifact_spdx(kind)            the SPDX id an artifact of a release record's `kind` ships under: the
                                   dashboard's own for DASHBOARD_LICENSE_KINDS, the root LICENSE's for every other
"""

from __future__ import annotations

import sys
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from versions import add_years  # noqa: E402

REPO = HERE.parents[1]
LICENSE_PATH = REPO / "LICENSE"
BSL = "BUSL-1.1"
TITLES = {"Business Source License 1.1": BSL, "Apache License": "Apache-2.0"}
DASHBOARD_LICENSE_PATH = REPO / "tools" / "dashboard" / "LICENSE"
DASHBOARD_SPDX = "LicenseRef-Opsybots-Commercial"
# The title of the dashboard's license maps to DASHBOARD_SPDX (customer-edition G spec 12.7; counsel
# approved the text 2026-10-21, C10.1), so R8b lets v1.0.0 through once tools/dashboard/LICENSE opens with it.
DASHBOARD_TITLES: dict[str, str] = {"OpsyBots Dashboard License": DASHBOARD_SPDX}
# The record kinds (record.SIGNED_KINDS, record.UNSIGNED_KINDS) that ship under the dashboard's license: the
# three zips tools/dashboard/LICENSE is carried in. The agents, the template functions and every template
# stay under the root LICENSE, the dashboard's install template included (it ships public under the BSL).
DASHBOARD_LICENSE_KINDS = ("dashboard-web", "dashboard-jobs", "dashboard-assets")
CHANGE_AFTER_YEARS = 2
CHANGE_LICENSE = "Apache-2.0"


class LicenseError(ValueError):
    pass


def spdx_id(text: str) -> str:
    first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    if first not in TITLES:
        raise LicenseError(f"LICENSE begins {first!r}, which is neither 'Business Source License 1.1' nor 'Apache License'")
    return TITLES[first]


def dashboard_spdx_id(text: str) -> str:
    first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    if first not in DASHBOARD_TITLES:
        raise LicenseError(f"tools/dashboard/LICENSE begins {first!r}, which is not the dashboard's own license title")
    return DASHBOARD_TITLES[first]


def artifact_spdx(kind: str) -> str:
    """The SPDX id of the license an artifact of `kind` ships under, read from the file it carries. A
    dashboard kind with no tools/dashboard/LICENSE on disk (the public tree) is refused, never given the
    root file's id."""
    if kind not in DASHBOARD_LICENSE_KINDS:
        return spdx_id(LICENSE_PATH.read_text())
    try:
        return dashboard_spdx_id(DASHBOARD_LICENSE_PATH.read_text())
    except FileNotFoundError:
        raise LicenseError("tools/dashboard/LICENSE does not exist") from None


def change_date(released_on: str) -> str:
    return add_years(date.fromisoformat(released_on), CHANGE_AFTER_YEARS).isoformat()


def record_license(license_text: str, released_on: str) -> dict | None:
    if spdx_id(license_text) != BSL:
        return None
    return {"spdx": BSL, "changeDate": change_date(released_on), "changeLicense": CHANGE_LICENSE}


def read(repo: Path = REPO) -> dict:
    try:
        spdx = spdx_id((Path(repo) / "LICENSE").read_text())
    except (OSError, LicenseError) as e:
        return {"error": str(e)}
    return {"spdx": spdx}


def read_dashboard(repo: Path = REPO) -> dict:
    try:
        spdx = dashboard_spdx_id((Path(repo) / "tools" / "dashboard" / "LICENSE").read_text())
    except FileNotFoundError:
        return {"error": "tools/dashboard/LICENSE does not exist"}
    except (OSError, UnicodeDecodeError, LicenseError) as e:
        return {"error": str(e)}
    return {"spdx": spdx}
