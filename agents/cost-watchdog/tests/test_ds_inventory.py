# SPDX-License-Identifier: Apache-2.0
"""cw-ds-inventory lists directories; it does not know which of them are idle.

#457's secondary half. The scanner enumerates Active directories, prices them at list rates,
and booked `total_monthly * 0.3` as recoverable waste, on `confidence="low"`, from a listing
its own description calls a thing "so you can decide whether all are still needed". Nothing
records where 30% came from.

It was disproved by the first account anyone asked about: the operator's own directories are in
use, managing VPN users for back-end access, so the constant invented $212/mo of waste that
does not exist. That was the second largest contributor to that account's cost pillar.

The honest version is an inventory with a real cost breakdown and no claim about what share of
it is recoverable. Detecting an idle directory means checking domain-joined resources, which
this scanner does not do, and building that is a capability rather than a constant.
"""

from __future__ import annotations

import pytest
from botocore.exceptions import ClientError
from opsybots_agents.scanning import PlannedScan, run_scan

from cost_watchdog.scanners import scan_directory_service_inventory


def _directory(directory_id: str, dtype: str = "MicrosoftAD", size: str = "Standard") -> dict:
    return {
        "DirectoryId": directory_id,
        "Name": f"{directory_id}.example.internal",
        "Type": dtype,
        "Edition": size,
        "Stage": "Active",
        "LaunchTime": None,
        "VpcSettings": {"VpcId": "vpc-abc123"},
        "ShareStatus": None,
    }


class _FakePaginator:
    def __init__(self, directories):
        self._directories = directories

    def paginate(self):
        return [{"DirectoryDescriptions": self._directories}]


class _FakeDs:
    def __init__(self, directories):
        self._directories = directories

    def get_paginator(self, name):
        assert name == "describe_directories"
        return _FakePaginator(self._directories)


class _RaisingDs:
    def get_paginator(self, name):
        raise ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "User: arn:aws:iam::123456789012:user/x is not authorized to perform: ds:DescribeDirectories on resource: *",
                }
            },
            "DescribeDirectories",
        )


def _scan(directories):
    return scan_directory_service_inventory("us-east-1", _FakeDs(directories))


class TestItClaimsNoMoney:
    def test_the_listing_books_no_recoverable_waste(self):
        findings = _scan([_directory("d-1"), _directory("d-2")])

        assert findings[0].recommendation.estimated_impact_usd_monthly == 0

    def test_it_is_marked_informational(self):
        findings = _scan([_directory("d-1")])

        assert findings[0].recommendation.action_type == "informational"

    def test_a_larger_estate_is_not_a_larger_waste_claim(self):
        """The 30% was applied to the total, so more directories meant more invented waste."""
        one = _scan([_directory("d-1")])
        many = _scan([_directory(f"d-{i}") for i in range(10)])

        assert one[0].recommendation.estimated_impact_usd_monthly == 0
        assert many[0].recommendation.estimated_impact_usd_monthly == 0


class TestItIsGradedAsAListing:
    def test_severity_is_flat_info(self):
        """It used to be graded by the full spend total, so an estate of working directories
        escalated purely for being large. The sibling informational findings are flat info."""
        assert _scan([_directory("d-1")])[0].severity == "info"

    def test_a_large_estate_does_not_escalate(self):
        assert _scan([_directory(f"d-{i}") for i in range(20)])[0].severity == "info"


class TestTheAdviceMatchesWhatTheScanKnows:
    def test_it_says_the_scan_did_not_check_usage(self):
        summary = _scan([_directory("d-1")])[0].recommendation.summary.lower()

        assert "does not check" in summary

    def test_it_calls_itself_an_inventory(self):
        summary = _scan([_directory("d-1")])[0].recommendation.summary.lower()

        assert "inventory" in summary


class TestPreservedBehaviour:
    def test_the_per_directory_cost_breakdown_survives(self):
        raw = _scan([_directory("d-1")])[0].evidence.raw

        assert raw[0]["id"] == "d-1"
        assert raw[0]["monthly_usd_estimate"] > 0

    def test_the_estate_total_is_still_stated_as_inventory_cost(self):
        findings = _scan([_directory("d-1")])

        assert "/mo" in findings[0].title

    def test_only_active_directories_are_listed(self):
        deleting = _directory("d-2") | {"Stage": "Deleting"}

        findings = _scan([_directory("d-1"), deleting])

        assert findings[0].resource.ids == ["d-1"]

    def test_no_directories_means_no_finding(self):
        assert _scan([]) == []

    def test_a_denied_call_is_recorded_not_passed(self):
        r = run_scan(
            PlannedScan(
                "ds", None, lambda: scan_directory_service_inventory("us-east-1", _RaisingDs())
            )
        )
        assert r.findings == [] and r.error is None
        assert r.unread == {"ds:DescribeDirectories": 1}

    def test_a_throttled_call_raises(self):
        class _Throttled:
            def get_paginator(self, name):
                raise ClientError({"Error": {"Code": "ThrottlingException"}}, "DescribeDirectories")

        with pytest.raises(ClientError):
            scan_directory_service_inventory("us-east-1", _Throttled())
