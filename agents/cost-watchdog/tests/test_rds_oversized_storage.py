# SPDX-License-Identifier: Apache-2.0
import pytest

from cost_watchdog.scanners import scan_rds_oversized_storage


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeRDS:
    def __init__(self, instances):
        self._instances = instances

    def get_paginator(self, name):
        assert name == "describe_db_instances"
        return _FakePaginator([{"DBInstances": self._instances}])


class _FakeCloudWatch:
    """Returns a fixed average FreeStorageSpace for every query. Each test below uses exactly
    one candidate instance, so which instance is being asked about never matters."""

    def __init__(self, avg_free_bytes):
        self._avg_free_bytes = avg_free_bytes

    def get_metric_statistics(self, **kwargs):
        return {"Datapoints": [{"Average": self._avg_free_bytes}]}


def _instance(identifier, allocated_gb, multi_az=False, cluster_id=None):
    db = {
        "DBInstanceIdentifier": identifier,
        "DBInstanceClass": "db.r5.large",
        "AllocatedStorage": allocated_gb,
        "MultiAZ": multi_az,
    }
    if cluster_id:
        db["DBClusterIdentifier"] = cluster_id
    return db


@pytest.mark.parametrize(
    "multi_az,cluster_id,expected_monthly",
    [
        (False, None, 5.75),
        (True, None, 11.50),
        (False, "aurora-cluster-1", 17.25),
    ],
    ids=["single-az", "multi-az", "multi-az-cluster-member"],
)
def test_rds_oversized_storage_is_priced_at_the_rds_rate_not_the_ec2_ebs_rate(
    multi_az, cluster_id, expected_monthly
):
    """Regression guard for ld7. If the scanner's call site ever reverts to
    pricing.ebs_volume_monthly(1, "gp3", region), RDS storage is priced at the EC2 EBS rate,
    which under-reports the waste figure on every RDS oversized-storage finding, and does so
    silently because the pricing function it calls (ebs_volume_monthly) is itself correct: the
    bug was never a wrong rate inside a function, it was the scanner calling the wrong
    function. The EC2 EBS gp3 rate is flat across every deployment shape, so reverting the
    call site collapses all three cases below to the SAME wrong monthly figure ($4.00)
    instead of the three distinct RDS gp3 rates this test pins.
    """
    allocated_gb = 100
    avg_free_gb = 80  # 80% free: over the 50% threshold, bills at (0.80 - 0.30) = 0.50 of allocated
    db = _instance("db-1", allocated_gb=allocated_gb, multi_az=multi_az, cluster_id=cluster_id)
    rds = _FakeRDS([db])
    cloudwatch = _FakeCloudWatch(avg_free_bytes=avg_free_gb * (1024**3))
    findings = scan_rds_oversized_storage("us-east-1", rds, cloudwatch)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["db-1"]
    monthly = -findings[0].recommendation.estimated_impact_usd_monthly
    assert round(monthly, 2) == expected_monthly
