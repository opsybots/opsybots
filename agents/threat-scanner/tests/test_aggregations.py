# SPDX-License-Identifier: Apache-2.0
from threat_scanner.scanners._aggregations import (
    AGG_PAGE_CAP,
    fetch_aggregation,
    severity_from_counts,
    sum_counts,
    unit_draft_severity,
)


class _FakeInspector:
    """Returns pre-canned pages and records the kwargs it was called with."""

    def __init__(self, pages):
        self._pages = list(pages)
        self.calls = []

    def list_finding_aggregations(self, **kwargs):
        self.calls.append(kwargs)
        return self._pages[len(self.calls) - 1]


def test_severity_from_counts_picks_highest_present():
    assert severity_from_counts({"critical": 3, "high": 9}) == "critical"
    assert severity_from_counts({"high": 1, "medium": 40}) == "high"
    assert severity_from_counts({"medium": 2}) == "medium"
    assert severity_from_counts({"low": 7}) == "low"


def test_severity_from_counts_treats_zero_as_absent():
    assert severity_from_counts({"critical": 0, "high": 0, "medium": 5}) == "medium"


def test_severity_from_counts_handles_empty_and_none():
    assert severity_from_counts({}) == "info"
    assert severity_from_counts(None) == "info"


def test_fetch_aggregation_unwraps_the_single_type_key():
    fake = _FakeInspector([{"responses": [{"repositoryAggregation": {"repository": "ui"}}]}])
    rows = fetch_aggregation(fake, "REPOSITORY")
    assert rows == [{"repository": "ui"}]


def test_fetch_aggregation_follows_pagination():
    fake = _FakeInspector(
        [
            {"responses": [{"a": {"n": 1}}], "nextToken": "t1"},
            {"responses": [{"a": {"n": 2}}]},
        ]
    )
    rows = fetch_aggregation(fake, "REPOSITORY")
    assert [r["n"] for r in rows] == [1, 2]
    assert fake.calls[0].get("nextToken") is None
    assert fake.calls[1]["nextToken"] == "t1"


def test_fetch_aggregation_stops_at_the_page_cap():
    pages = [
        {"responses": [{"a": {"n": i}}], "nextToken": f"t{i}"} for i in range(AGG_PAGE_CAP + 5)
    ]
    fake = _FakeInspector(pages)
    rows = fetch_aggregation(fake, "REPOSITORY")
    assert len(fake.calls) == AGG_PAGE_CAP
    assert len(rows) == AGG_PAGE_CAP


def test_sum_counts_adds_each_tier_and_ignores_missing():
    rows = [
        {"severityCounts": {"critical": 2, "high": 3}},
        {"severityCounts": {"critical": 1, "medium": 4}},
        {"severityCounts": None},
        {},
    ]
    assert sum_counts(rows) == {"critical": 3, "high": 3, "medium": 4, "low": 0, "all": 0}


def test_sum_counts_carries_the_all_total_separately_from_the_tiers():
    # "all" can exceed critical+high+medium+low, since Inspector's severityCounts payload also
    # folds in severities with no tracked tier (INFORMATIONAL, UNTRIAGED). A reconciliation check
    # comparing only the four tiers would miss a shortfall hiding entirely in "all".
    rows = [
        {"severityCounts": {"all": 100, "critical": 1}},
        {"severityCounts": {"all": 50, "high": 2}},
    ]
    total = sum_counts(rows)
    assert total["all"] == 150
    assert total["critical"] == 1
    assert total["high"] == 2


def test_unit_draft_severity_shifts_the_top_two_tiers_down():
    assert unit_draft_severity({"critical": 4092, "high": 24084}) == "high"
    assert unit_draft_severity({"critical": 1}) == "high"
    assert unit_draft_severity({"high": 7}) == "medium"


def test_unit_draft_severity_leaves_the_lower_tiers_alone():
    # Unreachable for a major unit (_split routes anything without a critical or high into the
    # roll-up), kept defensive so a future caller cannot get a silent surprise.
    assert unit_draft_severity({"medium": 2}) == "medium"
    assert unit_draft_severity({"low": 7}) == "low"
    assert unit_draft_severity({}) == "info"
    assert unit_draft_severity(None) == "info"


def test_unit_draft_severity_never_reads_the_count_itself():
    """One critical and four thousand draft the same. Density is a judgment the review makes with
    context; a count alone never manufactures a critical (the fleet's ESCALATION_CAP rule)."""
    assert unit_draft_severity({"critical": 1}) == unit_draft_severity({"critical": 4092})
