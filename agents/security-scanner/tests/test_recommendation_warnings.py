# SPDX-License-Identifier: Apache-2.0
"""Recommendations whose fix can cut off access end with a warning that says so."""

import json

import boto3
import pytest
from opsybots_agents.output_contract import bump_candidates, check_recommendation
from opsybots_agents.scanning import PlannedScan
from opsybots_agents.schema import Finding

from security_scanner import runner
from security_scanner.agent import _candidate_payload
from security_scanner.scanners import (
    scan_apigateway_tls_policy,
    scan_cloudtrail_posture,
    scan_elb_tls_policies,
    scan_rds_security_posture,
    scan_s3_posture,
    scan_sg_internet_exposure,
)

_REGION = "us-east-1"
_ACCOUNT = "111122223333"
_LB_ARN = f"arn:aws:elasticloadbalancing:{_REGION}:{_ACCOUNT}:loadbalancer/app/storefront/50dc6c495c0c9188"

_NEW_RANGES = (
    "Anyone connecting from outside the new ranges is cut off, so check who uses the rule first."
)
_APIGW_TLS = "Clients that cannot use TLS 1.2 or newer stop connecting, so check the TLS version in the access logs first."

_SELECTORS = "Setting event selectors replaces every selector a trail already has, so include the current ones in the change, or the trail stops recording the events they cover."

WARNINGS = {
    f"sec-cloudtrail-no-multiregion-{_REGION}": _SELECTORS,
    f"sec-cloudtrail-posture-{_REGION}": _SELECTORS,
    f"sec-sg-broad-internet-{_REGION}": _NEW_RANGES,
    f"sec-apigw-api-deprecated-tls-{_REGION}": _APIGW_TLS,
    f"sec-apigw-domain-deprecated-tls-{_REGION}": _APIGW_TLS,
    f"sec-rds-no-backup-{_REGION}": "Raising the retention period from 0 briefly takes the instance offline.",
    f"sec-rds-public-{_REGION}": (
        "Turning public access off takes effect at once and cuts off clients that connect over the internet, so give them a private path first. The --apply-immediately option also applies every other change waiting on the instance, and some of those cause downtime."
    ),
    f"sec-rds-no-deletion-protection-{_REGION}": (
        "The --apply-immediately option also applies every other change waiting on the instance, and some of those cause downtime."
    ),
    "sec-s3-no-strict-pab": (
        "A bucket that is public on purpose, such as one serving a website, stops working for its visitors once its public access is blocked. The account-level setting does that to every bucket, so find those buckets first."
    ),
    f"sec-sg-sensitive-ports-{_REGION}": _NEW_RANGES,
    f"sec-elb-deprecated-tls-{_REGION}": (
        "Clients that cannot use TLS 1.2 or newer are turned away, and a TLS 1.3 only policy turns away TLS 1.2 clients too, so check who connects first."
    ),
}


class _Paginator:
    def __init__(self, key, items):
        self._page = {key: items}

    def paginate(self, **kwargs):
        return iter([self._page])


class _Client:
    """Serves one page per operation, which is all these scanners read."""

    def __init__(self, **operations):
        self._operations = operations

    def get_paginator(self, name):
        return _Paginator(*self._operations[name])


class _S3:
    """One bucket with no Public Access Block that is otherwise in order."""

    def get_paginator(self, name):
        assert name == "list_buckets"
        return _Paginator("Buckets", [{"Name": "storefront-assets"}])

    def get_public_access_block(self, Bucket):
        return {"PublicAccessBlockConfiguration": {}}

    def get_bucket_encryption(self, Bucket):
        return {}

    def get_bucket_versioning(self, Bucket):
        return {"Status": "Enabled"}

    def get_bucket_logging(self, Bucket):
        return {"LoggingEnabled": {"TargetBucket": "access-logs"}}

    def get_bucket_policy_status(self, Bucket):
        return {"PolicyStatus": {"IsPublic": False}}


class _CloudTrail:
    """One sound multi-region trail with the given event selector."""

    def __init__(self, selector):
        self._selector = selector

    def describe_trails(self, **kwargs):
        trail = {
            "Name": "audit",
            "TrailARN": f"arn:aws:cloudtrail:{_REGION}:{_ACCOUNT}:trail/audit",
            "IsMultiRegionTrail": True,
            "LogFileValidationEnabled": True,
            "KmsKeyId": f"arn:aws:kms:{_REGION}:{_ACCOUNT}:key/7c4e2a9f",
            "CloudWatchLogsLogGroupArn": f"arn:aws:logs:{_REGION}:{_ACCOUNT}:log-group:audit",
        }
        return {"trailList": [trail]}

    def get_trail_status(self, Name):
        return {"IsLogging": True}

    def get_event_selectors(self, TrailName):
        return {"EventSelectors": [self._selector]}


def warned_candidates() -> dict[str, Finding]:
    rds = _Client(
        describe_db_instances=(
            "DBInstances",
            [
                {
                    "DBInstanceIdentifier": "orders-reporting",
                    "Engine": "postgres",
                    "PubliclyAccessible": True,
                    "DeletionProtection": True,
                    "BackupRetentionPeriod": 14,
                    "StorageEncrypted": True,
                },
                {
                    "DBInstanceIdentifier": "orders-scratch",
                    "Engine": "postgres",
                    "PubliclyAccessible": False,
                    "DeletionProtection": True,
                    "BackupRetentionPeriod": 0,
                    "StorageEncrypted": True,
                },
                {
                    "DBInstanceIdentifier": "orders-staging",
                    "Engine": "postgres",
                    "PubliclyAccessible": False,
                    "DeletionProtection": False,
                    "BackupRetentionPeriod": 14,
                    "StorageEncrypted": True,
                },
            ],
        )
    )
    ec2 = _Client(
        describe_security_groups=(
            "SecurityGroups",
            [
                {
                    "GroupId": "sg-0a1b2c3d4e5f67890",
                    "GroupName": "orders-db",
                    "VpcId": "vpc-0f9e8d7c6b5a43210",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 5432,
                            "ToPort": 5432,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                },
                {
                    "GroupId": "sg-0f9e8d7c6b5a43210",
                    "GroupName": "appliance",
                    "VpcId": "vpc-0f9e8d7c6b5a43210",
                    "IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
                },
            ],
        )
    )
    elbv2 = _Client(
        describe_load_balancers=(
            "LoadBalancers",
            [
                {
                    "LoadBalancerArn": _LB_ARN,
                    "LoadBalancerName": "storefront",
                    "Scheme": "internet-facing",
                }
            ],
        ),
        describe_listeners=(
            "Listeners",
            [
                {
                    "ListenerArn": _LB_ARN.replace(":loadbalancer/", ":listener/")
                    + "/f2f7dc8efc522ab2",
                    "Protocol": "HTTPS",
                    "Port": 443,
                    "SslPolicy": "ELBSecurityPolicy-2016-08",
                }
            ],
        ),
    )
    apigateway = _Client(
        get_rest_apis=("items", [{"id": "a1b2c3d4e5", "name": "orders"}]),
        get_domain_names=(
            "items",
            [{"domainName": "api.example.com", "securityPolicy": "TLS_1_0"}],
        ),
    )
    findings = [
        *scan_apigateway_tls_policy(_REGION, apigateway),
        *scan_cloudtrail_posture(
            _REGION, _CloudTrail({"IncludeManagementEvents": False}), _ACCOUNT
        ),
        *scan_cloudtrail_posture(_REGION, _CloudTrail({"ReadWriteType": "WriteOnly"}), _ACCOUNT),
        *scan_rds_security_posture(_REGION, rds),
        *scan_s3_posture(_S3()),
        *scan_sg_internet_exposure(_REGION, ec2),
        *scan_elb_tls_policies(_REGION, elbv2),
    ]
    return {f.finding_id: f for f in findings}


@pytest.mark.parametrize("finding_id, warning", WARNINGS.items())
def test_the_warning_is_added_after_the_review_and_the_model_never_reads_it(finding_id, warning):
    draft = warned_candidates()[finding_id]
    assert draft.recommendation.warning == warning
    (stored,) = bump_candidates("security-scanner", [draft])
    summary = stored.recommendation.summary
    assert summary == f"{draft.recommendation.summary} {warning}"
    assert check_recommendation(summary) == (summary, {})
    assert warning not in json.dumps(_candidate_payload([draft]))


def _stored_run(monkeypatch, use_llm: bool) -> tuple[str, str]:
    """The stored summary of a whole run, and what it has to be."""
    draft = warned_candidates()[f"sec-rds-public-{_REGION}"]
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
        f"{draft.recommendation.summary} {WARNINGS[f'sec-rds-public-{_REGION}']}"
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
