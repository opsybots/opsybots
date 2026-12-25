# SPDX-License-Identifier: Apache-2.0
import pytest

from sunset_scanner.severity import base_severity


@pytest.mark.parametrize(
    "days_until,forced,expected",
    [
        (None, True, "low"),  # advisory / no forced date
        (None, False, "low"),
        (-5, True, "critical"),  # already past + forced
        (-5, False, "high"),  # already past, not forced
        (0, True, "critical"),
        (30, True, "critical"),  # imminent + forced
        (30, False, "high"),
        (31, True, "high"),  # crosses into <=90 band
        (90, False, "high"),
        (91, True, "medium"),
        (180, True, "medium"),
        (181, True, "low"),  # more than 180 days out
    ],
)
def test_bands(days_until, forced, expected):
    assert base_severity(days_until, forced) == expected
