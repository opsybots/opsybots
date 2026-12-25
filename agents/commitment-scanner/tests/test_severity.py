# SPDX-License-Identifier: Apache-2.0
import pytest

from commitment_scanner.severity import severity_from_monthly_usd


@pytest.mark.parametrize(
    "usd,expected",
    [
        # Capped at high since #300: the cost pillar has no critical tier, so a dollar figure
        # can never outrank a security finding in the severity sort the two share.
        (100_000, "high"),
        (600, "high"),
        (500.01, "high"),
        (500, "high"),
        (100, "high"),
        (99.99, "medium"),
        (25, "medium"),
        (24.99, "low"),
        (0.01, "low"),
        (0, "info"),
        (-5, "info"),
    ],
)
def test_severity_bands(usd, expected):
    assert severity_from_monthly_usd(usd) == expected
