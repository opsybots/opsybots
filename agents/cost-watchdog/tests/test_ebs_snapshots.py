# SPDX-License-Identifier: Apache-2.0
"""Old EBS snapshots: only what AWS bills in full is a saving.

A standard snapshot shares its unchanged blocks with other snapshots, even of other volumes, and AWS
does not report which are its own. An archived one is stored and billed in full. The finding used to
book 35% of the disk size for every snapshot, which came from no price list.
"""

from datetime import datetime, timedelta, timezone

import pytest

from cost_watchdog.scanners import scan_orphan_snapshots

_GIB = 1024**3


class _FakeEC2:
    def __init__(self, snapshots):
        self._snapshots = snapshots

    def get_paginator(self, name):
        assert name == "describe_snapshots"
        return self

    def paginate(self, **kwargs):
        return iter([{"Snapshots": self._snapshots}])


def _snapshot(snapshot_id="snap-1", disk=100, full=None, *, age_days=800, **fields):
    """`full` is the GiB AWS reports the snapshot holds."""
    snapshot = {
        "SnapshotId": snapshot_id,
        "VolumeSize": disk,
        "StartTime": datetime.now(timezone.utc) - timedelta(days=age_days),
        "StorageTier": "standard",
        **fields,
    }
    if full is not None:
        snapshot["FullSnapshotSizeInBytes"] = full * _GIB
    return snapshot


def _archived(snapshot_id="snap-a", disk=100, full=None, **fields):
    return _snapshot(snapshot_id, disk, full, StorageTier="archive", **fields)


def _scan(*snapshots, region="us-east-1"):
    [finding] = scan_orphan_snapshots(region, _FakeEC2(list(snapshots)))
    return finding


def _saving(finding):
    return finding.recommendation.estimated_impact_usd_monthly


def test_standard_snapshots_claim_no_saving_and_are_still_reported_as_low():
    """An info finding would read as a passed check."""
    finding = _scan(_snapshot(disk=50_000, full=50_000))
    assert _saving(finding) == 0
    assert finding.severity == "low"
    assert "no saving is counted for them" in finding.description


def test_the_ceiling_is_what_the_snapshots_hold_not_the_size_of_the_disks():
    """A 100 GiB disk holding 20 GiB makes a 20 GiB snapshot."""
    description = _scan(_snapshot(disk=100, full=20)).description
    assert "up to 20.0 GB" in description
    assert "at most ~$1.00/mo" in description


@pytest.mark.parametrize("full", [None, 0])
def test_a_snapshot_with_no_reported_size_counts_as_its_whole_disk(full):
    """It cannot hold more than the disk, so "at most" stays true."""
    assert "at most ~$5.00/mo" in _scan(_snapshot(disk=100, full=full)).description


def test_the_ceiling_uses_the_regions_own_rate():
    """Frankfurt used to be priced at the us-east-1 rate, below what AWS charges there."""
    description = _scan(_snapshot(full=100), region="eu-central-1").description
    assert "at most ~$5.40/mo" in description


def test_a_snapshot_kept_in_a_local_zone_does_not_take_the_regions_lower_rate():
    zoned = _snapshot(full=100, AvailabilityZone="eu-central-1-ath-1a")
    assert "at most ~$8.10/mo" in _scan(zoned, region="eu-central-1").description
    regional = _snapshot(full=100, AvailabilityZone="eu-central-1a")
    assert "at most ~$5.40/mo" in _scan(regional, region="eu-central-1").description


def test_archived_snapshots_are_a_saving_at_the_archive_rate():
    """AWS stores an archived snapshot in full and shares none of it."""
    finding = _scan(_archived(disk=5_000, full=1_000))
    assert _saving(finding) == -12.50
    assert finding.severity == "low"
    assert "1,000.0 GB" in finding.description
    assert "~$12.50/mo" in finding.description
    assert "at most" not in finding.description


def test_the_severity_follows_the_archived_amount():
    assert _scan(_archived(full=2_000)).severity == "medium"
    assert _scan(_archived(full=8_000)).severity == "high"


def test_only_the_archived_snapshots_count_toward_the_saving():
    finding = _scan(_snapshot("snap-s", full=300), _archived("snap-a", full=100))
    assert sorted(finding.resource.ids) == ["snap-a", "snap-s"]
    assert _saving(finding) == -1.25
    assert "archive tier holds 1 of them" in finding.description
    assert "~$1.25/mo" in finding.description
    # The ceiling is for the standard one alone.
    assert "up to 300.0 GB" in finding.description
    assert "at most ~$15.00/mo" in finding.description


def test_an_archived_snapshot_with_no_reported_size_is_not_a_saving():
    """Its disk size is a ceiling, and a saving must not overstate."""
    finding = _scan(_archived(disk=100))
    assert _saving(finding) == 0
    assert finding.severity == "low"
    assert "at most ~$5.00/mo" in finding.description


def test_with_nothing_archived_no_amounts_are_stored():
    """The usual case. Up to 200 zeros would add bytes to the run file and say nothing."""
    assert _scan(_snapshot("snap-1"), _snapshot("snap-2")).metadata is None


def test_the_evidence_shows_what_each_amount_came_from():
    [row] = _scan(_archived(disk=100, full=40)).evidence.raw
    assert row["StorageTier"] == "archive"
    assert row["FullSnapshotSizeInBytes"] == 40 * _GIB


def test_a_recent_snapshot_is_not_reported():
    assert scan_orphan_snapshots("us-east-1", _FakeEC2([_snapshot(age_days=300)])) == []
