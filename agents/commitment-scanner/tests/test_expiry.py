# SPDX-License-Identifier: Apache-2.0
from datetime import datetime, timedelta, timezone

from commitment_scanner.scanners.expiry import scan_rds_ri_expiry, scan_savings_plans_expiry

NOW = datetime(2026, 7, 7, tzinfo=timezone.utc)


class _StubSP:
    """Serves describe_savings_plans as nextToken-driven pages.

    A plain list of plans is served as one page; a list of lists is served as one page per
    inner list, so a test can put the interesting plan on page two. savingsplans ships no
    botocore paginator, so this call is a hand-rolled loop (#299) and the fake has to model
    the token protocol rather than a paginator.
    """

    def __init__(self, plans):
        pages = plans if plans and isinstance(plans[0], list) else [plans]
        self._pages = pages
        self.tokens_seen: list[str | None] = []

    def describe_savings_plans(self, **kw):
        token = kw.get("nextToken")
        self.tokens_seen.append(token)
        idx = 0 if token is None else int(token)
        out = {"savingsPlans": self._pages[idx]}
        if idx + 1 < len(self._pages):
            out["nextToken"] = str(idx + 1)
        return out


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kw):
        return iter(self._pages)


class _StubRDS:
    """Serves describe_reserved_db_instances as pages.

    A plain list of reservations is served as one page; a list of lists is served as one
    page per inner list, so a test can put the interesting reservation on page two.
    """

    def __init__(self, ris):
        pages = ris if ris and isinstance(ris[0], list) else [ris]
        self._pages = [{"ReservedDBInstances": p} for p in pages]

    def get_paginator(self, name):
        assert name == "describe_reserved_db_instances"
        return _FakePaginator(self._pages)


def test_sp_expiry_flags_within_window_and_estimates_monthly():
    soon = (NOW + timedelta(days=20)).isoformat()
    later = (NOW + timedelta(days=200)).isoformat()
    sp = _StubSP(
        [
            {"savingsPlanId": "sp-soon", "commitment": "1.00", "end": soon},
            {"savingsPlanId": "sp-later", "commitment": "1.00", "end": later},
        ]
    )
    findings = scan_savings_plans_expiry(sp, now=NOW)
    assert [f.finding_id for f in findings] == ["commitment-expiry-sp-sp-soon"]
    # 1.00/hr * 730 = 730/mo
    assert findings[0].recommendation.estimated_impact_usd_monthly == 730.0
    # high, not critical: the cost pillar is capped there (#300).
    assert findings[0].severity == "high"


def test_rds_ri_expiry_flags_within_window():
    start = NOW - timedelta(days=350)  # 1yr term ends in ~15 days
    rds = _StubRDS(
        [
            {
                "ReservedDBInstanceId": "ri-1",
                "DBInstanceClass": "db.r5.large",
                "DBInstanceCount": 1,
                "State": "active",
                "StartTime": start,
                "Duration": 31536000,  # 365 days
                "FixedPrice": 0.0,
                "RecurringCharges": [
                    {"RecurringChargeAmount": 0.10, "RecurringChargeFrequency": "Hourly"}
                ],
            }
        ]
    )
    findings = scan_rds_ri_expiry(rds, now=NOW)
    assert [f.finding_id for f in findings] == ["commitment-expiry-rds-ri-ri-1"]
    # 0.10/hr * 730 = 73/mo
    assert findings[0].recommendation.estimated_impact_usd_monthly == 73.0
    assert findings[0].severity == "medium"


def test_rds_ri_expiry_reads_a_reservation_on_page_two():
    # DescribeReservedDBInstances defaults to MaxRecords=100, so an account with more than a
    # page of reservations used to lose every RI expiring past record 100. Page one here holds
    # only a reservation nowhere near expiry, so a first-page-only read finds nothing at all.
    far = NOW - timedelta(days=10)  # 1yr term ends in ~355 days
    soon = NOW - timedelta(days=350)  # 1yr term ends in ~15 days
    rds = _StubRDS(
        [
            [
                {
                    "ReservedDBInstanceId": "ri-far",
                    "DBInstanceClass": "db.r5.large",
                    "DBInstanceCount": 1,
                    "State": "active",
                    "StartTime": far,
                    "Duration": 31536000,
                    "FixedPrice": 0.0,
                    "RecurringCharges": [],
                }
            ],
            [
                {
                    "ReservedDBInstanceId": "ri-expiring",
                    "DBInstanceClass": "db.r5.large",
                    "DBInstanceCount": 2,
                    "State": "active",
                    "StartTime": soon,
                    "Duration": 31536000,
                    "FixedPrice": 0.0,
                    "RecurringCharges": [
                        {"RecurringChargeAmount": 0.10, "RecurringChargeFrequency": "Hourly"}
                    ],
                }
            ],
        ]
    )
    findings = scan_rds_ri_expiry(rds, now=NOW)
    assert [f.finding_id for f in findings] == ["commitment-expiry-rds-ri-ri-expiring"]
    # 0.10/hr * 730 hours * 2 instances = 146/mo
    assert findings[0].recommendation.estimated_impact_usd_monthly == 146.0
    assert "ri-expiring" in findings[0].title


def test_rds_ri_expiry_ignores_non_active_and_far_future():
    start = NOW - timedelta(days=10)  # ends in ~355 days
    rds = _StubRDS(
        [
            {
                "ReservedDBInstanceId": "ri-far",
                "State": "active",
                "StartTime": start,
                "Duration": 31536000,
                "FixedPrice": 0.0,
                "RecurringCharges": [],
            },
            {
                "ReservedDBInstanceId": "ri-dead",
                "State": "retired",
                "StartTime": NOW,
                "Duration": 1,
                "FixedPrice": 0.0,
                "RecurringCharges": [],
            },
        ]
    )
    assert scan_rds_ri_expiry(rds, now=NOW) == []


def test_sp_expiry_reads_every_page():
    """savingsplans has no botocore paginator, so nothing structural caught this call
    reading page one only. The expiring plan sits on page two (#299)."""
    soon = (NOW + timedelta(days=20)).isoformat()
    sp = _StubSP(
        [
            [{"savingsPlanId": "sp-page1", "commitment": "1.00", "end": None}],
            [{"savingsPlanId": "sp-page2", "commitment": "2.00", "end": soon}],
        ]
    )

    findings = scan_savings_plans_expiry(sp, now=NOW)

    assert [f.finding_id for f in findings] == ["commitment-expiry-sp-sp-page2"]
    assert sp.tokens_seen == [None, "1"], "did not follow nextToken to page two"


def test_sp_expiry_stops_when_the_token_stops_advancing():
    """A service that echoes the same token back must not spin forever."""

    class _StuckSP:
        def __init__(self):
            self.calls = 0

        def describe_savings_plans(self, **kw):
            self.calls += 1
            return {"savingsPlans": [], "nextToken": "same"}

    sp = _StuckSP()

    assert scan_savings_plans_expiry(sp, now=NOW) == []
    assert sp.calls <= 2
