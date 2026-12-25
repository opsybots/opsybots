# SPDX-License-Identifier: Apache-2.0
from botocore.exceptions import ClientError

from opsybots_agents import compute_optimizer as co


def test_resource_key_strips_arn_to_last_segment():
    assert co.resource_key("arn:aws:rds:us-east-1:111122223333:db:prod-db") == "prod-db"
    assert co.resource_key("arn:aws:ec2:us-east-1:111122223333:volume/vol-0abc") == "vol-0abc"
    assert co.resource_key("bare-identifier") == "bare-identifier"


def test_rightsizing_rec_is_constructible():
    rec = co.RightsizingRec(
        resource_arn="arn:aws:ec2:us-east-1:111122223333:instance/i-1",
        resource_type="ec2",
        current_config="m5.2xlarge",
        recommended_config="m5.xlarge",
        direction="over",
        finding_reason="CPUOverprovisioned",
        estimated_monthly_savings=42.5,
        performance_risk="Low",
        currency="USD",
    )
    assert rec.direction == "over"
    assert rec.estimated_monthly_savings == 42.5


class _FakeCO:
    """Minimal stand-in for a boto3 compute-optimizer client. Each method returns the
    single canned page it was constructed with (no nextToken)."""

    def __init__(self, *, status="Active", pages=None):
        self._status = status
        self._pages = pages or {}

    def get_enrollment_status(self):
        return {"status": self._status}

    def get_ec2_instance_recommendations(self, **kwargs):
        return self._pages.get("ec2", {"instanceRecommendations": []})

    def get_auto_scaling_group_recommendations(self, **kwargs):
        return self._pages.get("asg", {"autoScalingGroupRecommendations": []})

    def get_ebs_volume_recommendations(self, **kwargs):
        return self._pages.get("ebs", {"volumeRecommendations": []})

    def get_lambda_function_recommendations(self, **kwargs):
        return self._pages.get("lambda", {"lambdaFunctionRecommendations": []})

    def get_ecs_service_recommendations(self, **kwargs):
        return self._pages.get("ecs", {"ecsServiceRecommendations": []})

    def get_rds_database_recommendations(self, **kwargs):
        return self._pages.get("rds", {"rdsDBRecommendations": []})


def test_enrollment_status_reads_status_field():
    assert co.enrollment_status(_FakeCO(status="Active")) == "Active"
    assert co.enrollment_status(_FakeCO(status="Inactive")) == "Inactive"


_EC2_PAGE = {
    "instanceRecommendations": [
        {
            "instanceArn": "arn:aws:ec2:us-east-1:111122223333:instance/i-over",
            "currentInstanceType": "m5.2xlarge",
            "finding": "Overprovisioned",
            "findingReasonCodes": ["CPUOverprovisioned"],
            "recommendationOptions": [
                {
                    "instanceType": "m5.xlarge",
                    "performanceRisk": 1.0,
                    "savingsOpportunity": {
                        "estimatedMonthlySavings": {"currency": "USD", "value": 120.0},
                    },
                    # after-discounts must be IGNORED:
                    "savingsOpportunityAfterDiscounts": {
                        "estimatedMonthlySavings": {"currency": "USD", "value": 30.0},
                    },
                },
            ],
        },
        {
            "instanceArn": "arn:aws:ec2:us-east-1:111122223333:instance/i-under",
            "currentInstanceType": "t3.small",
            "finding": "Underprovisioned",
            "findingReasonCodes": ["CPUUnderprovisioned"],
            "recommendationOptions": [
                {"instanceType": "t3.large", "performanceRisk": 3.0, "savingsOpportunity": {}},
            ],
        },
    ]
}

_LAMBDA_PAGE = {
    "lambdaFunctionRecommendations": [
        {
            "functionArn": "arn:aws:lambda:us-east-1:111122223333:function:small",
            "currentMemorySize": 128,
            "finding": "NotOptimized",
            "findingReasonCodes": ["MemoryUnderprovisioned"],
            "memorySizeRecommendationOptions": [
                {
                    "memorySize": 512,
                    "savingsOpportunity": {
                        "estimatedMonthlySavings": {"currency": "USD", "value": 0.0}
                    },
                },
            ],
        },
    ]
}

_EBS_PAGE = {
    "volumeRecommendations": [
        {
            "volumeArn": "arn:aws:ec2:us-east-1:111122223333:volume/vol-over",
            "currentConfiguration": {"volumeType": "gp2", "volumeSize": 500},
            "finding": "NotOptimized",
            "volumeRecommendationOptions": [
                {
                    "configuration": {"volumeType": "gp3", "volumeSize": 500},
                    "performanceRisk": 0.0,
                    "savingsOpportunity": {
                        "estimatedMonthlySavings": {"currency": "USD", "value": 15.0}
                    },
                },
            ],
        },
    ]
}


def test_fetch_ec2_maps_direction_and_ignores_after_discounts():
    recs = co.fetch_recommendations(_FakeCO(pages={"ec2": _EC2_PAGE}), "us-east-1")
    over = [r for r in recs if r.resource_type == "ec2" and r.direction == "over"]
    under = [r for r in recs if r.resource_type == "ec2" and r.direction == "under"]
    assert len(over) == 1 and len(under) == 1
    assert over[0].estimated_monthly_savings == 120.0  # NOT 30.0 (after-discounts ignored)
    assert over[0].recommended_config == "m5.xlarge"
    assert under[0].estimated_monthly_savings == 0.0


def test_fetch_lambda_direction_from_reason_codes():
    recs = co.fetch_recommendations(_FakeCO(pages={"lambda": _LAMBDA_PAGE}), "us-east-1")
    assert len(recs) == 1
    assert recs[0].direction == "under"
    assert recs[0].resource_type == "lambda"
    assert recs[0].recommended_config == "512"


def test_fetch_ebs_direction_from_savings_sign():
    recs = co.fetch_recommendations(_FakeCO(pages={"ebs": _EBS_PAGE}), "us-east-1")
    assert len(recs) == 1
    assert recs[0].direction == "over"  # positive savings -> cost direction
    assert recs[0].estimated_monthly_savings == 15.0


def test_partition_by_direction_splits():
    recs = co.fetch_recommendations(_FakeCO(pages={"ec2": _EC2_PAGE}), "us-east-1")
    over, under = co.partition_by_direction(recs)
    assert {r.direction for r in over} == {"over"}
    assert {r.direction for r in under} == {"under"}


def test_fetch_reraises_access_denied():
    class _Denied(_FakeCO):
        def get_ec2_instance_recommendations(self, **kwargs):
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException"}}, "GetEC2InstanceRecommendations"
            )

    import pytest

    with pytest.raises(ClientError):
        co.fetch_recommendations(_Denied(), "us-east-1")


def test_fetch_skips_a_type_the_account_has_not_opted_in_to():
    class _NotOptedIn(_FakeCO):
        def get_rds_database_recommendations(self, **kwargs):
            raise ClientError(
                {"Error": {"Code": "OptInRequiredException"}}, "GetRDSDatabaseRecommendations"
            )

    recs = co.fetch_recommendations(_NotOptedIn(pages={"ec2": _EC2_PAGE}), "us-east-1")
    # ec2 recs still returned even though rds said the account is not opted in
    assert any(r.resource_type == "ec2" for r in recs)


def test_fetch_reraises_throttling_instead_of_dropping_a_type():
    class _Throttled(_FakeCO):
        def get_rds_database_recommendations(self, **kwargs):
            raise ClientError(
                {"Error": {"Code": "ThrottlingException"}}, "GetRDSDatabaseRecommendations"
            )

    import pytest

    with pytest.raises(ClientError):
        co.fetch_recommendations(_Throttled(pages={"ec2": _EC2_PAGE}), "us-east-1")


def test_a_denial_propagating_out_of_a_scan_is_recorded_under_the_named_action():
    from opsybots_agents.scanning import PlannedScan, run_scan

    class _Denied(_FakeCO):
        def get_ec2_instance_recommendations(self, **kwargs):
            raise ClientError(
                {
                    "Error": {
                        "Code": "AccessDeniedException",
                        "Message": "User is not authorized to perform: "
                        "compute-optimizer:GetEC2InstanceRecommendations on resource: *",
                    }
                },
                "GetEC2InstanceRecommendations",
            )

    result = run_scan(
        PlannedScan("co", None, lambda: co.fetch_recommendations(_Denied(), "us-east-1"))
    )
    assert result.unread == {"compute-optimizer:GetEC2InstanceRecommendations": 1}


_ECS_PAGE = {
    "ecsServiceRecommendations": [
        {
            "serviceArn": "arn:aws:ecs:us-east-1:1:service/clust/web",
            "currentServiceConfiguration": {"cpu": 1024, "memory": 2048},
            "finding": "Overprovisioned",
            "serviceRecommendationOptions": [
                {
                    "cpu": 512,
                    "memory": 1024,
                    "savingsOpportunity": {
                        "estimatedMonthlySavings": {"currency": "USD", "value": 40.0}
                    },
                },
            ],
        },
    ]
}

_RDS_PAGE = {
    "rdsDBRecommendations": [
        {
            "resourceArn": "arn:aws:rds:us-east-1:1:db:prod",
            "currentDBInstanceClass": "db.r6g.2xlarge",
            "instanceFinding": "Overprovisioned",
            "instanceRecommendationOptions": [
                {
                    "dbInstanceClass": "db.r6g.xlarge",
                    "savingsOpportunity": {
                        "estimatedMonthlySavings": {"currency": "USD", "value": 75.0}
                    },
                },
            ],
        },
    ]
}

_ASG_PAGE = {
    "autoScalingGroupRecommendations": [
        {
            "autoScalingGroupArn": "arn:aws:autoscaling:us-east-1:1:autoScalingGroup:x:autoScalingGroupName/web-asg",
            "autoScalingGroupName": "web-asg",
            "finding": "NotOptimized",
            "recommendationOptions": [
                {
                    "configuration": {"instanceType": "m6i.large"},
                    "savingsOpportunity": {
                        "estimatedMonthlySavings": {"currency": "USD", "value": 20.0}
                    },
                },
            ],
        },
    ]
}


def test_fetch_ecs_reads_savings_from_option_not_item():
    recs = co.fetch_recommendations(_FakeCO(pages={"ecs": _ECS_PAGE}), "us-east-1")
    assert len(recs) == 1
    rec = recs[0]
    assert rec.resource_type == "ecs"
    assert rec.direction == "over"
    assert rec.estimated_monthly_savings == 40.0
    assert "512" in rec.recommended_config
    assert "1024" in rec.recommended_config


def test_fetch_rds_over_provisioned():
    recs = co.fetch_recommendations(_FakeCO(pages={"rds": _RDS_PAGE}), "us-east-1")
    assert len(recs) == 1
    rec = recs[0]
    assert rec.resource_type == "rds"
    assert rec.direction == "over"
    assert rec.estimated_monthly_savings == 75.0
    assert rec.recommended_config == "db.r6g.xlarge"


def test_fetch_asg_not_optimized_direction_from_savings_sign():
    recs = co.fetch_recommendations(_FakeCO(pages={"asg": _ASG_PAGE}), "us-east-1")
    assert len(recs) == 1
    rec = recs[0]
    assert rec.resource_type == "asg"
    assert rec.direction == "over"
    assert rec.estimated_monthly_savings == 20.0
    assert rec.recommended_config == "m6i.large"


def _asg_page(*, savings, performance_risk=None):
    item = {
        "autoScalingGroupArn": "arn:aws:autoscaling:us-east-1:1:autoScalingGroup:x:autoScalingGroupName/web-asg",
        "autoScalingGroupName": "web-asg",
        "finding": "NotOptimized",
        "recommendationOptions": [
            {
                "configuration": {"instanceType": "m6i.large"},
                "savingsOpportunity": {
                    "estimatedMonthlySavings": {"currency": "USD", "value": savings}
                },
            }
        ],
    }
    if performance_risk is not None:
        item["currentPerformanceRisk"] = performance_risk
    return {"autoScalingGroupRecommendations": [item]}


def _ebs_page(*, savings, performance_risk=None):
    item = {
        "volumeArn": "arn:aws:ec2:us-east-1:1:volume/vol-1",
        "currentConfiguration": {"volumeType": "gp2", "volumeSize": 500},
        "finding": "NotOptimized",
        "volumeRecommendationOptions": [
            {
                "configuration": {"volumeType": "gp3", "volumeSize": 500},
                "savingsOpportunity": {
                    "estimatedMonthlySavings": {"currency": "USD", "value": savings}
                },
            }
        ],
    }
    if performance_risk is not None:
        item["currentPerformanceRisk"] = performance_risk
    return {"volumeRecommendations": [item]}


def test_zero_savings_low_risk_asg_goes_to_the_cost_lens():
    """AWS calls a NotOptimized fixed-pool group "either oversized or running workloads that
    might cause performance issues", so the verdict is direction-ambiguous. The old fallback
    resolved it to "under" whenever a dollar figure was missing, which is exactly the case on
    an account that has not enabled savings estimation, so cost right-sizing candidates landed
    in performance-scanner and cost-watchdog never saw them."""
    recs = co.fetch_recommendations(
        _FakeCO(pages={"asg": _asg_page(savings=0.0, performance_risk="Low")}), "us-east-1"
    )
    assert [r.direction for r in recs] == ["over"]


def test_zero_savings_high_risk_asg_stays_in_the_performance_lens():
    """A stated performance risk is the signal that keeps it here, and now it is the stated
    reason rather than a side effect of a missing dollar figure."""
    recs = co.fetch_recommendations(
        _FakeCO(pages={"asg": _asg_page(savings=0.0, performance_risk="High")}), "us-east-1"
    )
    assert [r.direction for r in recs] == ["under"]


def test_zero_savings_very_high_risk_ebs_stays_in_the_performance_lens():
    """EBS's currentPerformanceRisk scale runs to VeryHigh, which must count the same as High."""
    recs = co.fetch_recommendations(
        _FakeCO(pages={"ebs": _ebs_page(savings=0.0, performance_risk="VeryHigh")}), "us-east-1"
    )
    assert [r.direction for r in recs] == ["under"]


def test_zero_savings_ebs_with_no_risk_field_goes_to_the_cost_lens():
    """An absent field is not a high risk. Defaulting to "under" on absence is the original
    defect in a different disguise."""
    recs = co.fetch_recommendations(_FakeCO(pages={"ebs": _ebs_page(savings=0.0)}), "us-east-1")
    assert [r.direction for r in recs] == ["over"]


def test_positive_savings_still_wins_over_a_high_risk_flag():
    """A stated saving is a stated saving. Ruling Q5 routes on the saving first and uses the
    risk only to break a zero-savings tie."""
    recs = co.fetch_recommendations(
        _FakeCO(pages={"asg": _asg_page(savings=20.0, performance_risk="High")}), "us-east-1"
    )
    assert [r.direction for r in recs] == ["over"]
