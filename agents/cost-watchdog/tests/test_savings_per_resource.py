# SPDX-License-Identifier: Apache-2.0
"""Accepting a resource leaves what a scan without it would have claimed.

Each finding here covers resources that save different amounts, so dividing its saving evenly is
wrong. Findings with one rate for every resource (Elastic IPs, NAT gateways, alarms, web ACLs,
accelerators) are left to be divided evenly, which is exact for them.
"""

import json
from datetime import datetime, timezone

import pytest
from opsybots_agents.schema import RESOURCE_ID_CAP
from opsybots_agents.suppressions import (
    SAVINGS_BY_ID_KEY,
    Suppression,
    SuppressionFile,
    apply,
)

from cost_watchdog import scanners
from cost_watchdog.agent import _candidate_payload
from cost_watchdog.reconcile import reconcile_compute_optimizer

_ACCOUNT = "111122223333"
_GB = 1024**3


class _Client:
    """Answers each operation with a fixed response, paginated or not."""

    def __init__(self, **answers):
        self._answers = answers

    def get_paginator(self, operation):
        answer = self._answers[operation]

        class _Paginator:
            def paginate(self, **kwargs):
                return iter([answer(**kwargs) if callable(answer) else answer])

        return _Paginator()

    def __getattr__(self, operation):
        answer = self._answers.get(operation, {})
        return lambda **kwargs: answer(**kwargs) if callable(answer) else answer


def _metric(**point):
    return _Client(get_metric_statistics={"Datapoints": [point]})


# --- one scan per finding, over the resources it is given ------------------------------------------


def _volumes(scan):
    def run(volumes, region):
        found = [
            {
                "VolumeId": name,
                "Size": size,
                "VolumeType": "gp2",
                "CreateTime": datetime(2026, 1, 1, tzinfo=timezone.utc),
            }
            for name, size in volumes
        ]
        return scan(region, _Client(describe_volumes={"Volumes": found}))

    return run


def _snapshots(snapshots, region):
    found = [
        {
            "SnapshotId": name,
            "VolumeSize": gb,
            "FullSnapshotSizeInBytes": gb * _GB,
            "StorageTier": tier,
            "StartTime": datetime(2024, 1, 1, tzinfo=timezone.utc),
        }
        for name, tier, gb in snapshots
    ]
    return scanners.scan_orphan_snapshots(region, _Client(describe_snapshots={"Snapshots": found}))


def _load_balancers(balancers, region):
    found = [
        {"LoadBalancerName": name, "LoadBalancerArn": name, "Type": kind}
        for name, kind in balancers
    ]
    groups = {"TargetGroups": [{"TargetGroupArn": "tg", "TargetType": "instance"}]}
    client = _Client(
        describe_load_balancers={"LoadBalancers": found},
        describe_target_groups=groups,
        describe_target_health={"TargetHealthDescriptions": []},
    )
    return scanners.scan_idle_load_balancers(region, client)


def _log_groups(scan, **retention):
    def run(groups, region):
        found = [
            {"logGroupName": name, "storedBytes": int(gb * _GB), **retention} for name, gb in groups
        ]
        return scan(region, _Client(describe_log_groups={"logGroups": found}))

    return run


def _databases(databases):
    return [
        {
            "DBInstanceIdentifier": name,
            "DBInstanceArn": f"arn:aws:rds:us-east-1:{_ACCOUNT}:db:{name}",
            "DBInstanceClass": instance_class,
            "Engine": "postgres",
            "MultiAZ": multi_az,
            "AllocatedStorage": storage,
        }
        for name, instance_class, multi_az, storage in databases
    ]


def _rds(databases):
    return _Client(
        describe_db_instances={"DBInstances": _databases(databases)},
        list_tags_for_resource={"TagList": []},
        # Every smaller size is on sale.
        describe_orderable_db_instance_options={"OrderableDBInstanceOptions": [{}]},
    )


def _rds_multi_az(databases, region):
    return scanners.scan_rds_multiaz_nonprod(region, _rds(databases))


def _rds_storage(databases, region):
    free = _metric(Average=80.0 * _GB)
    return scanners.scan_rds_oversized_storage(region, _rds(databases), free)


def _rds_low_cpu(databases, region):
    return scanners.scan_rds_idle_cpu(region, _rds(databases), _metric(Maximum=4.0, Average=2.0))


def _dms(instances, region):
    found = [
        {
            "ReplicationInstanceIdentifier": name,
            "ReplicationInstanceArn": name,
            "ReplicationInstanceClass": instance_class,
            "ReplicationInstanceStatus": "available",
        }
        for name, instance_class in instances
    ]
    client = _Client(
        describe_replication_instances={"ReplicationInstances": found},
        describe_replication_tasks={"ReplicationTasks": []},
    )
    return scanners.scan_dms_idle_replication_instances(region, client)


def _transfer(servers, region):
    found = [{"ServerId": name, "Protocols": protocols} for name, protocols in servers]
    client = _Client(list_servers={"Servers": found})
    return scanners.scan_transfer_family_idle(region, client, _metric(Sum=0.0))


def _compute_optimizer(services, region):
    found = [
        {
            "serviceArn": name,
            "finding": "Overprovisioned",
            "serviceRecommendationOptions": [
                {"savingsOpportunity": {"estimatedMonthlySavings": {"value": saving}}}
            ],
        }
        for name, saving in services
    ]
    client = _Client(
        get_enrollment_status={"status": "Active"},
        get_ecs_service_recommendations={"ecsServiceRecommendations": found},
    )
    return scanners.scan_compute_optimizer_rightsizing(region, client)


def _service_arn(cluster, service):
    return f"arn:aws:ecs:us-east-1:{_ACCOUNT}:service/{cluster}/{service}"


# scan -> (the resource to accept, the ones to keep, region). The resource's name comes first.
CASES = {
    "unattached volumes": (
        _volumes(scanners.scan_unattached_ebs_volumes),
        ("vol-big", 4000),
        [("vol-small", 10), ("vol-mid", 25)],
        "us-east-1",
    ),
    "gp2 volumes": (
        _volumes(scanners.scan_gp2_volumes),
        ("vol-big", 4000),
        [("vol-small", 10), ("vol-mid", 25)],
        "us-east-1",
    ),
    # Only an archived snapshot is billed in full, so only it has a saving.
    "old snapshots, an archived one accepted": (
        _snapshots,
        ("snap-archived", "archive", 8000),
        [("snap-small", "archive", 100), ("snap-standard", "standard", 500)],
        "us-east-1",
    ),
    "old snapshots, a standard one accepted": (
        _snapshots,
        ("snap-standard", "standard", 500),
        [("snap-archived", "archive", 8000)],
        "us-east-1",
    ),
    # The two kinds cost the same in us-east-1.
    "load balancers": (
        _load_balancers,
        ("nlb", "network"),
        [("alb-1", "application"), ("alb-2", "application")],
        "sa-east-1",
    ),
    "logs that never expire": (
        _log_groups(scanners.scan_log_groups_no_retention),
        ("/app/big", 5000),
        [("/app/small", 1), ("/app/tiny", 0.001)],
        "us-east-1",
    ),
    "logs kept too long": (
        _log_groups(scanners.scan_log_groups_long_retention, retentionInDays=3653),
        ("/audit/big", 5000),
        [("/audit/small", 100), ("/audit/tiny", 0.001)],
        "us-east-1",
    ),
    "RDS Multi-AZ": (
        _rds_multi_az,
        ("dev-big", "db.r6g.2xlarge", True, 100),
        [("dev-small", "db.t4g.micro", True, 100)],
        "us-east-1",
    ),
    "RDS Multi-AZ, no price for the one kept": (
        _rds_multi_az,
        ("dev-big", "db.r6g.2xlarge", True, 100),
        [("dev-odd", "db.zz9.large", True, 100)],
        "us-east-1",
    ),
    "RDS storage": (
        _rds_storage,
        ("orders", "db.m6g.large", True, 100),
        [("carts", "db.m6g.large", False, 100)],
        "us-east-1",
    ),
    "RDS low CPU": (
        _rds_low_cpu,
        ("orders", "db.r6g.2xlarge", True, 100),
        [("carts", "db.t4g.small", False, 100)],
        "us-east-1",
    ),
    "RDS low CPU, no price for the one accepted": (
        _rds_low_cpu,
        ("odd", "db.zz9.large", False, 100),
        [("carts", "db.r6g.2xlarge", False, 100)],
        "us-east-1",
    ),
    "DMS": (
        _dms,
        ("big", "dms.r5.xlarge"),
        [("small", "dms.t3.medium")],
        "us-east-1",
    ),
    "Transfer Family": (
        _transfer,
        ("s-many", ["SFTP", "FTPS", "FTP"]),
        [("s-one", ["SFTP"])],
        "us-east-1",
    ),
    # Same service name in two clusters, so the end of the ARN does not tell them apart.
    "Compute Optimizer": (
        _compute_optimizer,
        (_service_arn("prod", "web"), 90.0),
        [(_service_arn("dev", "web"), 4.0)],
        "us-east-1",
    ),
}


def _accept(finding, ids):
    doc = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id=finding.finding_id,
                resource_ids=list(ids),
                reason="known",
                added_by="me",
                added_at="2026-12-22",
            )
        ]
    )
    (out,) = apply([finding], doc, rescale_impact=True)[0]
    return out


def _impact(finding):
    return finding.recommendation.estimated_impact_usd_monthly


@pytest.mark.parametrize("case", CASES)
def test_accepting_a_resource_leaves_what_a_scan_without_it_claims(case):
    scan, accepted, kept, region = CASES[case]
    [everything] = scan([accepted, *kept], region)
    [without_it] = scan(kept, region)
    assert _impact(_accept(everything, [accepted[0]])) == pytest.approx(
        _impact(without_it), abs=0.011
    )


@pytest.mark.parametrize("case", CASES)
def test_the_amounts_add_up_to_what_the_finding_claims(case):
    scan, accepted, kept, region = CASES[case]
    [finding] = scan([accepted, *kept], region)
    savings = finding.metadata[SAVINGS_BY_ID_KEY]
    assert list(savings) == finding.resource.ids
    assert sum(savings.values()) == pytest.approx(-_impact(finding), abs=0.006)


def test_accepting_every_listed_volume_leaves_the_cost_of_the_unlisted_ones():
    volumes = [(f"vol-{i}", 100) for i in range(RESOURCE_ID_CAP)]
    unlisted = [("vol-huge", 9000), ("vol-large", 1000)]
    scan = _volumes(scanners.scan_unattached_ebs_volumes)
    [finding] = scan(volumes + unlisted, "us-east-1")
    [only_unlisted] = scan(unlisted, "us-east-1")

    assert list(finding.metadata[SAVINGS_BY_ID_KEY]) == finding.resource.ids
    out = _accept(finding, finding.resource.ids)
    assert out.severity == finding.severity
    assert _impact(out) == _impact(only_unlisted)


def test_a_service_reported_elsewhere_takes_its_own_amount_with_it():
    arns = [_service_arn(cluster, "web") for cluster in ("prod", "dev")] + [
        _service_arn("prod", "worker")
    ]
    [rightsizing] = _compute_optimizer(list(zip(arns, (90.0, 4.0, 7.0))), "us-east-1")
    reported = rightsizing.model_copy(
        update={
            "finding_id": "cw-ecs-idle-services-us-east-1",
            "tags": ["ecs"],
            "metadata": None,
            "resource": rightsizing.resource.model_copy(
                update={"type": "aws:ecs:service", "ids": ["prod/web"]}
            ),
        }
    )
    [_, left] = reconcile_compute_optimizer([reported, rightsizing])
    # The match is by service name, so it takes both. Only the worker's own saving may be left.
    assert left.resource.ids == [arns[2]]
    assert _impact(left) == -7.0
    assert left.metadata[SAVINGS_BY_ID_KEY] == {arns[2]: 7.0}
    assert [row["resource"] for row in left.evidence.raw] == [arns[2]]


def test_the_model_is_not_sent_the_amounts():
    [logs] = _log_groups(scanners.scan_log_groups_no_retention)([("/app/a", 5)], "us-east-1")
    [volumes] = _volumes(scanners.scan_gp2_volumes)([("vol-a", 5)], "us-east-1")
    sent = _candidate_payload([logs, volumes])
    assert SAVINGS_BY_ID_KEY not in json.dumps(sent)
    # What the model used to be sent, unchanged: the signal it had, and no metadata at all.
    assert sent[0]["metadata"] == {"compliance_signal": True}
    assert sent[1]["metadata"] is None
    # The stored finding keeps them.
    assert SAVINGS_BY_ID_KEY in volumes.model_dump(mode="json")["metadata"]
