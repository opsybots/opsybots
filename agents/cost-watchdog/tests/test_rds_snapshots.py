# SPDX-License-Identifier: BUSL-1.1
from datetime import datetime, timedelta, timezone

from cost_watchdog.scanners import scan_rds_old_manual_snapshots


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeRDS:
    def __init__(self, snapshots=None, cluster_snapshots=None):
        self._s = snapshots or []
        self._c = cluster_snapshots or []

    def get_paginator(self, name):
        if name == "describe_db_snapshots":
            return _FakePaginator([{"DBSnapshots": self._s}])
        if name == "describe_db_cluster_snapshots":
            return _FakePaginator([{"DBClusterSnapshots": self._c}])
        raise AssertionError(name)


def _old(days=200):
    return datetime.now(timezone.utc) - timedelta(days=days)


def _snapshot(identifier, size=100, age_days=200):
    return {
        "DBSnapshotIdentifier": identifier,
        "AllocatedStorage": size,
        "SnapshotCreateTime": _old(age_days),
    }


def _cluster_snapshot(identifier, size=100, age_days=200):
    return {
        "DBClusterSnapshotIdentifier": identifier,
        "AllocatedStorage": size,
        "SnapshotCreateTime": _old(age_days),
    }


def test_an_aurora_only_estate_is_no_longer_a_clean_pass():
    """Aurora storage and snapshots are CLUSTER-level constructs with their own API, and
    describe_db_snapshots does not return them at all, so an Aurora-only account read clean on
    this check with real spend unexamined. security-scanner's public-snapshot check already
    pages both operations for the same reason."""
    rds = _FakeRDS(cluster_snapshots=[_cluster_snapshot("aur-snap-1")])
    findings = scan_rds_old_manual_snapshots("us-east-1", rds)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["aur-snap-1"]


def test_instance_and_cluster_snapshots_are_reported_together():
    rds = _FakeRDS(
        snapshots=[_snapshot("inst-snap")],
        cluster_snapshots=[_cluster_snapshot("aur-snap")],
    )
    findings = scan_rds_old_manual_snapshots("us-east-1", rds)
    assert len(findings) == 1
    assert sorted(findings[0].resource.ids) == ["aur-snap", "inst-snap"]
    kinds = {row["kind"] for row in findings[0].evidence.raw}
    assert kinds == {"db-snapshot", "db-cluster-snapshot"}


def test_a_recent_cluster_snapshot_is_not_reported():
    """The negative control: the age filter must apply to both shapes."""
    rds = _FakeRDS(cluster_snapshots=[_cluster_snapshot("fresh", age_days=5)])
    assert scan_rds_old_manual_snapshots("us-east-1", rds) == []


def test_an_instance_only_estate_still_works():
    rds = _FakeRDS(snapshots=[_snapshot("inst-snap")])
    findings = scan_rds_old_manual_snapshots("us-east-1", rds)
    assert findings[0].resource.ids == ["inst-snap"]


def test_cluster_snapshot_size_counts_toward_the_estimate():
    small = scan_rds_old_manual_snapshots("us-east-1", _FakeRDS(snapshots=[_snapshot("a", 100)]))
    both = scan_rds_old_manual_snapshots(
        "us-east-1",
        _FakeRDS(snapshots=[_snapshot("a", 100)], cluster_snapshots=[_cluster_snapshot("b", 100)]),
    )
    assert (
        both[0].recommendation.estimated_impact_usd_monthly
        < small[0].recommendation.estimated_impact_usd_monthly
    )
