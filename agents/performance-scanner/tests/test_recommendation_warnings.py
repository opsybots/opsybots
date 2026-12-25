# SPDX-License-Identifier: Apache-2.0
"""Recommendations whose fix can cause an outage, lose data or an address, or cannot be undone,
end with a warning that says so."""

import json

import boto3
import pytest
from opsybots_agents.output_contract import bump_candidates, check_recommendation
from opsybots_agents.scanning import PlannedScan
from opsybots_agents.schema import Finding

from performance_scanner import runner
from performance_scanner.agent import _candidate_payload
from performance_scanner.scanners import (
    scan_apigw_stage_no_caching,
    scan_compute_optimizer_underprovisioned,
    scan_ec2_burst_credit_exhaustion,
    scan_rds_cpu_saturation,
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
            "finding": "Underprovisioned",
            "currentInstanceType": "m6id.xlarge",
            "recommendationOptions": [{"instanceType": "m6id.2xlarge"}],
        },
    ),
    "asg": (
        "get_auto_scaling_group_recommendations",
        "autoScalingGroupRecommendations",
        {
            "autoScalingGroupArn": _ARN.format("autoscaling", "autoScalingGroup:storefront"),
            "autoScalingGroupName": "storefront",
            "finding": "NotOptimized",
            "currentPerformanceRisk": "High",
        },
    ),
    "ebs": (
        "get_ebs_volume_recommendations",
        "volumeRecommendations",
        {
            "volumeArn": _ARN.format("ec2", "volume/vol-0a1b2c3d4e5f67890"),
            "finding": "NotOptimized",
            "currentPerformanceRisk": "High",
        },
    ),
    "lambda": (
        "get_lambda_function_recommendations",
        "lambdaFunctionRecommendations",
        {
            "functionArn": _ARN.format("lambda", "function:orders-api"),
            "finding": "NotOptimized",
            "findingReasonCodes": ["MemoryUnderprovisioned"],
            "currentMemorySize": 1024,
            "memorySizeRecommendationOptions": [{"memorySize": 2048}],
        },
    ),
    "ecs": (
        "get_ecs_service_recommendations",
        "ecsServiceRecommendations",
        {
            "serviceArn": _ARN.format("ecs", "service/prod/checkout"),
            "finding": "Underprovisioned",
            "currentServiceConfiguration": {"cpu": 1024, "memory": 2048},
            "serviceRecommendationOptions": [{"cpu": 2048, "memory": 2048}],
        },
    ),
    "rds": (
        "get_rds_database_recommendations",
        "rdsDBRecommendations",
        {
            "resourceArn": _ARN.format("rds", "db:orders-db"),
            "instanceFinding": "Underprovisioned",
            "currentDBInstanceClass": "db.r6g.xlarge",
            "instanceRecommendationOptions": [{"dbInstanceClass": "db.r6g.2xlarge"}],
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


_RDS_RESIZE = "The DB instance is unavailable while its class changes; a Multi-AZ instance, or an Aurora writer with a replica, fails over instead with a brief interruption."

WARNINGS = {
    f"perf-co-underprovisioned-ec2-{_REGION}": (
        "Stopping an instance clears its instance store volumes and releases its public IP address, unless that is an Elastic IP. If the instance belongs to an Auto Scaling group, the group may terminate it when it stops and launch a replacement."
    ),
    f"perf-co-underprovisioned-rds-{_REGION}": _RDS_RESIZE,
    f"perf-rds-cpu-saturation-{_REGION}": _RDS_RESIZE,
    f"perf-ec2-burst-credit-{_REGION}": (
        "Changing the instance type requires stopping the instance, which releases its public IP address unless that is an Elastic IP. If the instance belongs to an Auto Scaling group, the group may terminate it when it stops and launch a replacement."
    ),
    f"perf-apigw-no-caching-{_REGION}": (
        "Caching a response that differs by caller can show one caller another's data, so leave those methods uncached or make what identifies the caller part of the cache key. Every path parameter, query string or header that changes a response must be part of the cache key as well, or a request for one item can be answered with another."
    ),
}


class _Paginator:
    def __init__(self, key, items):
        self._page = {key: items}

    def paginate(self, **kwargs):
        return iter([self._page])


class _RDS:
    def get_paginator(self, name):
        assert name == "describe_db_instances"
        return _Paginator(
            "DBInstances",
            [{"DBInstanceIdentifier": "orders-db", "DBInstanceClass": "db.r6g.large"}],
        )


class _CloudWatch:
    def get_metric_statistics(self, **kwargs):
        return {"Datapoints": [{"ExtendedStatistics": {"p95": 92.0}}]}


class _EC2:
    """One running t3 instance in standard credit mode."""

    def get_paginator(self, name):
        if name == "describe_instances":
            instance = {"InstanceId": "i-0a1b2c3d4e5f67890", "InstanceType": "t3.small"}
            return _Paginator("Reservations", [{"Instances": [instance]}])
        assert name == "describe_instance_credit_specifications"
        return _Paginator(
            "InstanceCreditSpecifications",
            [{"InstanceId": "i-0a1b2c3d4e5f67890", "CpuCredits": "standard"}],
        )


class _CreditBalance:
    def get_metric_statistics(self, **kwargs):
        return {"Datapoints": [{kwargs["Statistics"][0]: 0.5}]}


class _ApiGateway:
    def get_paginator(self, name):
        if name == "get_resources":
            method = {"methodIntegration": {"type": "AWS_PROXY"}}
            return _Paginator("items", [{"path": "/orders", "resourceMethods": {"GET": method}}])
        assert name == "get_rest_apis"
        return _Paginator("items", [{"id": "a1b2c3d4e5", "name": "orders"}])

    def get_stages(self, restApiId):
        return {"item": [{"stageName": "prod", "cacheClusterEnabled": False}]}


def resize_candidate(kind: str) -> Finding:
    (finding,) = scan_compute_optimizer_underprovisioned(_REGION, _ComputeOptimizer(kind))
    assert finding.finding_id == f"perf-co-underprovisioned-{kind}-{_REGION}"
    return finding


def warned_candidates() -> dict[str, Finding]:
    findings = [
        resize_candidate("ec2"),
        resize_candidate("rds"),
        *scan_apigw_stage_no_caching(_REGION, _ApiGateway()),
        *scan_rds_cpu_saturation(_REGION, _RDS(), _CloudWatch()),
        *scan_ec2_burst_credit_exhaustion(_REGION, _EC2(), _CreditBalance()),
    ]
    return {f.finding_id: f for f in findings}


@pytest.mark.parametrize("finding_id, warning", WARNINGS.items())
def test_the_warning_is_added_after_the_review_and_the_model_never_reads_it(finding_id, warning):
    draft = warned_candidates()[finding_id]
    assert draft.recommendation.warning == warning
    (stored,) = bump_candidates("performance-scanner", [draft])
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


def _stored_run(monkeypatch, use_llm: bool) -> tuple[str, str]:
    """The stored summary of a whole run, and what it has to be."""
    draft = warned_candidates()[f"perf-ec2-burst-credit-{_REGION}"]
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
        f"{draft.recommendation.summary} {WARNINGS[f'perf-ec2-burst-credit-{_REGION}']}"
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
