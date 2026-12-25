# SPDX-License-Identifier: Apache-2.0
"""The product's licence as the release tooling reads it (open source v2 design, section 5).

One reading of the committed LICENSE for preflight's R8, the SBOMs and the release records, so none of
them can disagree with the file a customer receives. One license, Apache 2.0, covers every artifact.

    spdx_id(LICENSE text)   Apache-2.0, from the first two non-empty lines; anything else refuses
    product_spdx()          the id every artifact of a release ships under, read from LICENSE
    read(repo)              {"spdx": ...} or {"error": ...}, for preflight's R8
"""

from __future__ import annotations

from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
LICENSE_PATH = REPO / "LICENSE"
APACHE = "Apache-2.0"
# How the standard text opens. The title alone would also match the older Apache License 1.1.
APACHE_OPENS = ("Apache License", "Version 2.0, January 2004")


class LicenseError(ValueError):
    pass


def spdx_id(text: str) -> str:
    opens = tuple([ln.strip() for ln in text.splitlines() if ln.strip()][:2])
    if opens != APACHE_OPENS:
        raise LicenseError(f"LICENSE begins {' / '.join(opens)!r}, not {' / '.join(APACHE_OPENS)!r}")
    return APACHE


def product_spdx() -> str:
    return spdx_id(LICENSE_PATH.read_text())


def read(repo: Path = REPO) -> dict:
    try:
        return {"spdx": spdx_id((Path(repo) / "LICENSE").read_text())}
    except (OSError, UnicodeDecodeError, LicenseError) as e:
        return {"error": str(e)}
