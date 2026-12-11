# SPDX-License-Identifier: BUSL-1.1
"""The product's LICENSE at the root of every agent zip (customer-edition G spec 4.6: BSL requires
the License "on each original or modified copy of the Licensed Work", and each zip is a copy)."""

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
