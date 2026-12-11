# SPDX-License-Identifier: BUSL-1.1
"""The licence at every agent zip's root, and never over a dependency's own (G spec 4.6)."""

import pytest

from license_file import LicenseCollision, place_license


def test_the_license_is_copied_byte_for_byte(tmp_path):
    src = tmp_path / "LICENSE"
    src.write_bytes(b"Business Source License 1.1\n")
    stage = tmp_path / "stage"
    stage.mkdir()
    place_license(stage, src)
    assert (stage / "LICENSE").read_bytes() == src.read_bytes()


def test_a_wheel_license_at_the_zip_root_refuses(tmp_path):
    src = tmp_path / "LICENSE"
    src.write_text("ours\n")
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "LICENSE").write_text("a dependency's\n")
    with pytest.raises(LicenseCollision):
        place_license(stage, src)
    assert (stage / "LICENSE").read_text() == "a dependency's\n"
