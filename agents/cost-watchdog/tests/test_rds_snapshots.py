# SPDX-License-Identifier: Apache-2.0
from datetime import datetime, timedelta, timezone

import pytest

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


# --- The amount: AWS does not say what deleting a snapshot frees, so none is claimed -------------

_GIB = 1024**3


def _scan(*, region="us-east-1", **snapshots):
    [finding] = scan_rds_old_manual_snapshots(region, _FakeRDS(**snapshots))
    return finding


def test_old_snapshots_claim_no_saving_and_are_still_reported_as_low():
    """Snapshots of one database share blocks, and backup storage is free up to the size of the
    databases, so the real charge can be nothing. An info finding would read as a passed check."""
    finding = _scan(snapshots=[_snapshot("a", 50_000)])
    assert finding.recommendation.estimated_impact_usd_monthly == 0
    assert finding.severity == "low"


def test_the_ceiling_uses_the_rds_backup_rate():
    """$0.095 a GB-month. It used to be the EBS snapshot rate times 0.8, $0.04, so the stated upper
    bound was below what AWS charges."""
    assert "at most ~$9.50/mo" in _scan(snapshots=[_snapshot("a", 100)]).description


def test_aurora_snapshots_use_the_aurora_rate():
    aurora = {**_cluster_snapshot("a", 100), "Engine": "aurora-postgresql"}
    assert "at most ~$2.10/mo" in _scan(cluster_snapshots=[aurora]).description
    # A Multi-AZ DB cluster is not Aurora, though its snapshots come from the same call.
    cluster = {**_cluster_snapshot("a", 100), "Engine": "postgres"}
    assert "at most ~$9.50/mo" in _scan(cluster_snapshots=[cluster]).description


def test_the_ceiling_uses_the_regions_own_rate():
    finding = _scan(region="eu-central-1", snapshots=[_snapshot("a", 100)])
    assert "at most ~$10.30/mo" in finding.description


def test_the_size_aws_reports_beats_the_size_of_the_disk():
    """A 100 GB disk holding 20 GB makes a 20 GB snapshot."""
    small = {**_snapshot("a", 100), "FullSnapshotSizeInBytes": 20 * _GIB}
    assert "at most ~$1.90/mo" in _scan(snapshots=[small]).description
    assert "up to 20.0 GB" in _scan(snapshots=[small]).description


def test_instance_and_cluster_snapshots_both_count_toward_the_ceiling():
    aurora = {**_cluster_snapshot("b", 100), "Engine": "aurora-mysql"}
    finding = _scan(snapshots=[_snapshot("a", 100)], cluster_snapshots=[aurora])
    assert "at most ~$11.60/mo" in finding.description


@pytest.mark.parametrize("engine", ["aurora-mysql", "docdb", "neptune"])
@pytest.mark.parametrize("placeholder", [0, 1])
def test_a_snapshot_with_no_reported_size_is_left_out_of_the_ceiling_out_loud(engine, placeholder):
    """AWS returns 0 for most cluster snapshots of these engines and 1 for some, whatever they
    hold. Counted as a size, either would make "at most" untrue."""
    unsized = {**_cluster_snapshot("b", placeholder), "Engine": engine}
    finding = _scan(snapshots=[_snapshot("a", 100)], cluster_snapshots=[unsized])
    assert "at most ~$9.50/mo" in finding.description
    assert "AWS reports no size for 1 of them" in finding.description

    only_unsized = _scan(cluster_snapshots=[unsized])
    assert only_unsized.severity == "low"
    assert "at most" not in only_unsized.description
