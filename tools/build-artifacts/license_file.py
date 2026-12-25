# SPDX-License-Identifier: Apache-2.0
"""The product's LICENSE at the root of every agent zip (Apache 2.0, section 4(a): whoever
redistributes the work gives its recipients a copy of the License)."""

from __future__ import annotations

import shutil
from pathlib import Path


class LicenseCollision(RuntimeError):
    pass


def place_license(stage: Path, license_path: Path) -> None:
    """Copy `license_path` to `stage/LICENSE`. A dependency that installs its own top-level LICENSE would
    be overwritten silently, or would overwrite ours, so that refuses instead."""
    target = stage / "LICENSE"
    if target.exists():
        raise LicenseCollision(f"{target} already exists: a dependency installs a top-level LICENSE into the zip root")
    shutil.copyfile(license_path, target)
