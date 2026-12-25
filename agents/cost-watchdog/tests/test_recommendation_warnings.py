# SPDX-License-Identifier: Apache-2.0
"""Recommendations whose fix can cause an outage, lose data or an address, or cannot be undone,
end with a warning that says so."""

import json
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from opsybots_agents.output_contract import bump_candidates, check_recommendation
from opsybots_agents.scanning import PlannedScan
from opsybots_agents.schema import Finding

from cost_watchdog import runner
from cost_watchdog.agent import _candidate_payload
from cost_watchdog.reconcile import reconcile_compute_optimizer
from cost_watchdog.scanners import (
    scan_compute_optimizer_rightsizing,
    scan_global_accelerator_no_endpoints,
    scan_idle_nat_gateways,
    scan_log_groups_long_retention,
    scan_log_groups_no_retention,
    scan_orphan_snapshots,
    scan_rds_idle_cpu,
    scan_rds_old_manual_snapshots,
    scan_transfer_family_idle,
    scan_unassociated_eips,
    scan_unattached_ebs_volumes,
)

_REGION = "us-east-1"
_ACCOUNT = "111122223333"
_ARN = f"arn:aws:{{}}:{_REGION}:{_ACCOUNT}:{{}}"

# kind -> (operation, response key, one recommendation as Compute Optimizer returns it)
_RECOMMENDATIONS = {
    "ec2": (
        "get_ec2_instance_recommendations",
        "instanceRecommendations",
        {
            "instanceArn": _ARN.format("ec2", "instance/i-0a1b2c3d4e5f67890"),
            "finding": "Overprovisioned",
            "currentInstanceType": "m6id.xlarge",
            "recommendationOptions": [{"instanceType": "m6id.large"}],
        },
    ),
    "asg": (
        "get_auto_scaling_group_recommendations",
        "autoScalingGroupRecommendations",
        {
            "autoScalingGroupArn": _ARN.format("autoscaling", "autoScalingGroup:storefront"),
            "autoScalingGroupName": "storefront",
            "finding": "NotOptimized",
            "recommendationOptions": [
                {"savingsOpportunity": {"estimatedMonthlySavings": {"value": 70.0}}}
            ],
        },
    ),
    "ebs": (
        "get_ebs_volume_recommendations",
        "volumeRecommendations",
        {
            "volumeArn": _ARN.format("ec2", "volume/vol-0a1b2c3d4e5f67890"),
            "finding": "NotOptimized",
            "volumeRecommendationOptions": [
                {"savingsOpportunity": {"estimatedMonthlySavings": {"value": 12.0}}}
            ],
        },
    ),
    "lambda": (
        "get_lambda_function_recommendations",
        "lambdaFunctionRecommendations",
        {
            "functionArn": _ARN.format("lambda", "function:orders-api"),
            "finding": "NotOptimized",
            "findingReasonCodes": ["MemoryOverprovisioned"],
            "currentMemorySize": 1024,
            "memorySizeRecommendationOptions": [{"memorySize": 512}],
        },
    ),
    "ecs": (
        "get_ecs_service_recommendations",
        "ecsServiceRecommendations",
        {
            "serviceArn": _ARN.format("ecs", "service/prod/checkout"),
            "finding": "Overprovisioned",
            "currentServiceConfiguration": {"cpu": 1024, "memory": 2048},
            "serviceRecommendationOptions": [{"cpu": 512, "memory": 2048}],
        },
    ),
    "rds": (
        "get_rds_database_recommendations",
        "rdsDBRecommendations",
        {
            "resourceArn": _ARN.format("rds", "db:orders-db"),
            "instanceFinding": "Overprovisioned",
            "currentDBInstanceClass": "db.r6g.xlarge",
            "instanceRecommendationOptions": [{"dbInstanceClass": "db.r6g.large"}],
        },
    ),
}


class _ComputeOptimizer:
    """An enrolled account with one recommendation, of one resource type."""

    def __init__(self, kind):
        self._operation, self._key, self._item = _RECOMMENDATIONS[kind]

    def get_enrollment_status(self):
        return {"status": "Active"}

    def __getattr__(self, operation):
        answer = {self._key: [self._item]} if operation == self._operation else {}
        return lambda **kwargs: answer


_LOG_RETENTION = "A new retention period deletes the existing events that are older than it."

_RELEASED_ADDRESS = "A released Elastic IP address may not come back, so check that no DNS record or allowlist still uses it."
_RDS_RESIZE = "The DB instance is unavailable while its class changes; a Multi-AZ instance, or an Aurora writer with a replica, fails over instead with a brief interruption."

WARNINGS = {
    f"cw-ebs-unattached-{_REGION}": (
        "A deleted volume cannot be recovered unless a Recycle Bin retention rule keeps it, and then for 7 days at most. Take a snapshot first of any volume whose data may still be needed."
    ),
    f"cw-ebs-old-snapshots-{_REGION}": (
        "A deleted snapshot cannot be recovered unless a Recycle Bin retention rule keeps it, and then only until the rule's retention period ends. An old snapshot can be the only copy of a volume that no longer exists, so check what it holds first."
    ),
    f"cw-rds-old-snapshots-{_REGION}": (
        "A deleted RDS snapshot cannot be recovered, because Recycle Bin does not cover RDS. An old manual snapshot can be the only copy of a deleted database, or of data from before the automated backups start, so check what it holds first."
    ),
    f"cw-natgw-idle-{_REGION}": _RELEASED_ADDRESS,
    f"cw-eip-unassociated-{_REGION}": (_RELEASED_ADDRESS),
    f"cw-ga-no-endpoints-{_REGION}": (
        "Deleting an accelerator gives up the static IP addresses AWS assigned to it, so check that nothing still uses them first."
    ),
    f"cw-co-rightsizing-ec2-{_REGION}": (
        "Stopping an instance clears its instance store volumes and releases its public IP address, unless that is an Elastic IP. If the instance belongs to an Auto Scaling group, the group may terminate it when it stops and launch a replacement."
    ),
    f"cw-co-rightsizing-rds-{_REGION}": _RDS_RESIZE,
    f"cw-logs-no-retention-{_REGION}": _LOG_RETENTION,
    f"cw-logs-long-retention-{_REGION}": _LOG_RETENTION,
    f"cw-rds-idle-cpu-{_REGION}": _RDS_RESIZE,
    f"cw-transfer-idle-{_REGION}": (
        "A partner that sends files only now and then can look idle here. Deleting the server also deletes its users, and a replacement gets a different endpoint address."
    ),
}


class _Paginator:
    def __init__(self, key, items):
        self._page = {key: items}

    def paginate(self, **kwargs):
        return iter([self._page])


_OLD = datetime.now(timezone.utc) - timedelta(days=800)


class _Volumes:
    def get_paginator(self, name):
        assert name == "describe_volumes"
        volume = {
            "VolumeId": "vol-0a1b2c3d4e5f67890",
            "Size": 500,
            "VolumeType": "gp3",
            "CreateTime": _OLD,
        }
        return _Paginator("Volumes", [volume])


class _Snapshots:
    """One snapshot in each storage tier, which share one finding."""

    def get_paginator(self, name):
        assert name == "describe_snapshots"
        return _Paginator(
            "Snapshots",
            [
                {
                    "SnapshotId": f"snap-{tier}",
                    "VolumeSize": 500,
                    "FullSnapshotSizeInBytes": 200 * 1024**3,
                    "StorageTier": tier,
                    "StartTime": _OLD,
                }
                for tier in ("standard", "archive")
            ],
        )


class _RDSSnapshots:
    """One instance snapshot and one Aurora cluster snapshot, which share one finding."""

    def get_paginator(self, name):
        if name == "describe_db_snapshots":
            snapshot = {
                "DBSnapshotIdentifier": "orders-db-final",
                "Engine": "postgres",
                "AllocatedStorage": 100,
                "SnapshotCreateTime": _OLD,
            }
            return _Paginator("DBSnapshots", [snapshot])
        assert name == "describe_db_cluster_snapshots"
        snapshot = {
            "DBClusterSnapshotIdentifier": "billing-cluster-final",
            "Engine": "aurora-postgresql",
            "AllocatedStorage": 1,
            "SnapshotCreateTime": _OLD,
        }
        return _Paginator("DBClusterSnapshots", [snapshot])


class _EC2:
    def describe_addresses(self):
        return {
            "Addresses": [{"AllocationId": "eipalloc-0a1b2c3d4e5f67890", "PublicIp": "192.0.2.10"}]
        }


class _NatEC2:
    def get_paginator(self, name):
        assert name == "describe_nat_gateways"
        gateway = {
            "NatGatewayId": "nat-0a1b2c3d4e5f67890",
            "VpcId": "vpc-0f9e8d7c6b5a43210",
            "SubnetId": "subnet-0a1b2c3d4e5f67890",
        }
        return _Paginator("NatGateways", [gateway])


class _NoTraffic:
    def get_metric_statistics(self, **kwargs):
        return {"Datapoints": []}


class _GlobalAccelerator:
    """One deployed accelerator with no listeners, so no endpoints."""

    def get_paginator(self, name):
        if name == "list_listeners":
            return _Paginator("Listeners", [])
        assert name == "list_accelerators"
        return _Paginator(
            "Accelerators",
            [
                {
                    "AcceleratorArn": f"arn:aws:globalaccelerator::{_ACCOUNT}:accelerator/storefront",
                    "Name": "storefront",
                    "Status": "DEPLOYED",
                }
            ],
        )


class _Logs:
    """One group that never expires and one kept for ten years."""

    def get_paginator(self, name):
        assert name == "describe_log_groups"
        return _Paginator(
            "logGroups",
            [
                {"logGroupName": "/app/orders", "storedBytes": 200 * 1024**3},
                {
                    "logGroupName": "/audit/orders",
                    "storedBytes": 200 * 1024**3,
                    "retentionInDays": 3653,
                },
            ],
        )


class _RDS:
    def get_paginator(self, name):
        if name == "describe_orderable_db_instance_options":
            return _Paginator("OrderableDBInstanceOptions", [{"DBInstanceClass": "db.r6g.large"}])
        assert name == "describe_db_instances"
        return _Paginator(
            "DBInstances",
            [{"DBInstanceIdentifier": "orders-db", "DBInstanceClass": "db.r6g.xlarge"}],
        )


class _CloudWatch:
    def get_metric_statistics(self, **kwargs):
        return {"Datapoints": [{"Maximum": 4.0, "Average": 2.0}]}


class _Transfer:
    def get_paginator(self, name):
        assert name == "list_servers"
        server = {"ServerId": "s-0a1b2c3d4e5f67890", "Protocols": ["SFTP"], "State": "ONLINE"}
        return _Paginator("Servers", [server])


class _NoBytes:
    def get_metric_statistics(self, **kwargs):
        return {"Datapoints": [{"Sum": 0.0}]}


def idle_rds_candidate() -> Finding:
    (finding,) = scan_rds_idle_cpu(_REGION, _RDS(), _CloudWatch())
    return finding


def resize_candidate(kind: str) -> Finding:
    (finding,) = scan_compute_optimizer_rightsizing(_REGION, _ComputeOptimizer(kind))
    assert finding.finding_id == f"cw-co-rightsizing-{kind}-{_REGION}"
    return finding


def warned_candidates() -> dict[str, Finding]:
    findings = [
        *scan_unattached_ebs_volumes(_REGION, _Volumes()),
        *scan_orphan_snapshots(_REGION, _Snapshots()),
        *scan_rds_old_manual_snapshots(_REGION, _RDSSnapshots()),
        *scan_unassociated_eips(_REGION, _EC2()),
        *scan_idle_nat_gateways(_REGION, _NatEC2(), _NoTraffic()),
        *scan_global_accelerator_no_endpoints(_REGION, _GlobalAccelerator()),
        resize_candidate("ec2"),
        resize_candidate("rds"),
        *scan_log_groups_no_retention(_REGION, _Logs()),
        *scan_log_groups_long_retention(_REGION, _Logs()),
        idle_rds_candidate(),
        *scan_transfer_family_idle(_REGION, _Transfer(), _NoBytes()),
    ]
    return {f.finding_id: f for f in findings}


@pytest.mark.parametrize("finding_id, warning", WARNINGS.items())
def test_the_warning_is_added_after_the_review_and_the_model_never_reads_it(finding_id, warning):
    draft = warned_candidates()[finding_id]
    assert draft.recommendation.warning == warning
    (stored,) = bump_candidates("cost-watchdog", [draft])
    summary = stored.recommendation.summary
    assert summary == f"{draft.recommendation.summary} {warning}"
    assert check_recommendation(summary) == (summary, {})
    assert warning not in json.dumps(_candidate_payload([draft]))


@pytest.mark.parametrize("kind", ["asg", "ebs", "lambda", "ecs"])
def test_a_resize_that_stops_nothing_carries_no_stop_warning(kind):
    recommendation = resize_candidate(kind).recommendation
    assert recommendation.warning is None
    assert "instance store" not in recommendation.summary
    assert "outage" not in recommendation.summary


def test_the_outage_survives_reconciling_the_two_rds_findings():
    # Both name orders-db, so the Compute Optimizer finding is dropped and the idle one is stored.
    reconciled = reconcile_compute_optimizer([idle_rds_candidate(), resize_candidate("rds")])
    (stored,) = bump_candidates("cost-watchdog", reconciled)
    assert stored.finding_id == f"cw-rds-idle-cpu-{_REGION}"
    assert stored.recommendation.summary.endswith(" " + WARNINGS[stored.finding_id])


def _stored_run(monkeypatch, use_llm: bool) -> tuple[str, str]:
    """The stored summary of a whole run, and what it has to be."""
    draft = warned_candidates()[f"cw-eip-unassociated-{_REGION}"]
    plan = PlannedScan("fake", None, lambda: [draft])
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: [plan])
    run, _results = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=use_llm,
        session=boto3.Session(region_name="us-east-1"),
    )
    (finding,) = run.findings
    return finding.recommendation.summary, (
        f"{draft.recommendation.summary} {WARNINGS[f'cw-eip-unassociated-{_REGION}']}"
    )


def test_a_run_without_the_model_stores_the_warning(monkeypatch):
    stored, expected = _stored_run(monkeypatch, use_llm=False)
    assert stored == expected


def test_a_run_whose_review_raises_stores_the_warning(monkeypatch):
    def _raise(candidates, scope):
        raise RuntimeError("bedrock unavailable")

    monkeypatch.setattr(runner.agent_module, "review_findings_with_llm", _raise)
    stored, expected = _stored_run(monkeypatch, use_llm=True)
    assert stored == expected
