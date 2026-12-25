# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals

from cost_watchdog.scanners import scan_idle_load_balancers

_ALB = "arn:aws:elasticloadbalancing:us-east-1:111:loadbalancer/app/my-alb/abc"


def _client_error(code, op):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, op)


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeELBv2:
    def __init__(self, lbs, target_groups, health, health_errors=None):
        self._lbs = lbs
        self._tgs = target_groups  # dict lb arn -> list of target-group dicts
        self._health = health  # dict tg arn -> list of TargetHealthDescriptions
        self._health_errors = health_errors or {}  # dict tg arn -> ClientError to raise

    def get_paginator(self, name):
        if name == "describe_load_balancers":
            return _FakePaginator([{"LoadBalancers": self._lbs}])
        assert name == "describe_target_groups"
        return _TargetGroupPaginator(self._tgs)

    def describe_target_health(self, TargetGroupArn):
        if TargetGroupArn in self._health_errors:
            raise self._health_errors[TargetGroupArn]
        return {"TargetHealthDescriptions": self._health.get(TargetGroupArn, [])}


class _TargetGroupPaginator:
    def __init__(self, tgs):
        self._tgs = tgs

    def paginate(self, LoadBalancerArn):
        return iter([{"TargetGroups": self._tgs.get(LoadBalancerArn, [])}])


def _lb(arn=_ALB, name="my-alb", lb_type="application"):
    return {"LoadBalancerArn": arn, "LoadBalancerName": name, "Type": lb_type}


def test_alb_with_only_a_lambda_target_group_is_not_flagged():
    """Health checks are DISABLED by default for a lambda target group, so its targets report
    `unavailable`, never `healthy`. Counting only `healthy` made every Lambda-backed ALB read
    idle, and this finding tells the customer to delete it."""
    elbv2 = _FakeELBv2(
        lbs=[_lb()],
        target_groups={_ALB: [{"TargetGroupArn": "tg-lambda", "TargetType": "lambda"}]},
        health={
            "tg-lambda": [
                {
                    "TargetHealth": {
                        "State": "unavailable",
                        "Reason": "Target.HealthCheckDisabled",
                    }
                }
            ]
        },
    )
    assert scan_idle_load_balancers("us-east-1", elbv2) == []


def test_alb_with_no_target_groups_at_all_is_not_flagged():
    """A redirect-only or fixed-response-only listener has zero target groups by construction,
    so `healthy` never leaves 0 and the LB was indistinguishable from a genuinely idle one."""
    elbv2 = _FakeELBv2(lbs=[_lb()], target_groups={_ALB: []}, health={})
    assert scan_idle_load_balancers("us-east-1", elbv2) == []


def test_alb_with_an_instance_target_group_at_zero_healthy_is_still_flagged():
    """The negative control. The fix must not over-correct into reporting nothing at all."""
    elbv2 = _FakeELBv2(
        lbs=[_lb()],
        target_groups={_ALB: [{"TargetGroupArn": "tg-inst", "TargetType": "instance"}]},
        health={"tg-inst": [{"TargetHealth": {"State": "unhealthy"}}]},
    )
    findings = scan_idle_load_balancers("us-east-1", elbv2)
    assert len(findings) == 1
    assert findings[0].resource.ids == [_ALB]


def test_alb_with_a_healthy_instance_target_is_not_flagged():
    elbv2 = _FakeELBv2(
        lbs=[_lb()],
        target_groups={_ALB: [{"TargetGroupArn": "tg-inst", "TargetType": "instance"}]},
        health={"tg-inst": [{"TargetHealth": {"State": "healthy"}}]},
    )
    assert scan_idle_load_balancers("us-east-1", elbv2) == []


def test_alb_with_an_access_denied_target_health_is_not_flagged():
    """A denied describe_target_health must not be swallowed into an undercount. A swallowed
    error leaves `healthy` undercounted, and an undercount pushes the load balancer toward
    `healthy == 0`, which is the "delete this" finding: the swallow would bias in exactly the
    destructive direction this task exists to remove. The load balancer's health is UNKNOWN
    here, not zero, so it must not be reported."""
    elbv2 = _FakeELBv2(
        lbs=[_lb()],
        target_groups={_ALB: [{"TargetGroupArn": "tg-inst", "TargetType": "instance"}]},
        health={},
        health_errors={"tg-inst": _client_error("AccessDeniedException", "DescribeTargetHealth")},
    )
    with capture_refusals() as unread:
        assert scan_idle_load_balancers("us-east-1", elbv2) == []
    assert unread == {"elasticloadbalancing:DescribeTargetHealth": 1}


def test_alb_with_a_non_access_denied_target_health_error_propagates():
    """Anything other than access-denied must propagate rather than be swallowed. A swallowed
    error leaves `healthy` undercounted, and an undercount pushes the load balancer toward
    `healthy == 0`, which is the "delete this" finding: silently reporting idle on an
    unrelated failure would bias in exactly the destructive direction this task exists to
    remove. This is the same skip-or-raise shape reliability-scanner and performance-scanner
    use for their own `is_access_denied` checks."""
    elbv2 = _FakeELBv2(
        lbs=[_lb()],
        target_groups={_ALB: [{"TargetGroupArn": "tg-inst", "TargetType": "instance"}]},
        health={},
        health_errors={"tg-inst": _client_error("ThrottlingException", "DescribeTargetHealth")},
    )
    with pytest.raises(ClientError):
        scan_idle_load_balancers("us-east-1", elbv2)


def test_a_mixed_lambda_and_instance_alb_is_not_flagged():
    """One lambda target group is enough to make the healthy count unreadable for the whole
    load balancer, so the LB is skipped rather than guessed at."""
    elbv2 = _FakeELBv2(
        lbs=[_lb()],
        target_groups={
            _ALB: [
                {"TargetGroupArn": "tg-lambda", "TargetType": "lambda"},
                {"TargetGroupArn": "tg-inst", "TargetType": "instance"},
            ]
        },
        health={"tg-lambda": [], "tg-inst": [{"TargetHealth": {"State": "unhealthy"}}]},
    )
    assert scan_idle_load_balancers("us-east-1", elbv2) == []


def test_an_nlb_with_no_target_groups_is_still_flagged():
    """The second negative control, and the one that pins the skip's SCOPE.

    The zero-target-group skip exists because an ALB listener can redirect or return a fixed
    response and so have no target group while serving live traffic. Neither action exists on
    a Network or Gateway Load Balancer: an NLB listener forwards to a target group or it
    serves nothing. So an NLB with no target groups is genuinely idle and must still be
    reported. Without this test the skip silently widens to every load balancer type and the
    fix for a false positive becomes a false negative nobody can see."""
    nlb = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/net/my-nlb/abc"
    elbv2 = _FakeELBv2(
        lbs=[_lb(arn=nlb, name="my-nlb", lb_type="network")],
        target_groups={nlb: []},
        health={},
    )
    findings = scan_idle_load_balancers("us-east-1", elbv2)
    assert len(findings) == 1
    assert findings[0].resource.ids == [nlb]


def test_a_gwlb_with_no_target_groups_is_still_flagged():
    """The same regression guard as the NLB test above, for the other non-application type the
    skip must exclude. The code condition is identical (`lb["Type"] == "application"`), but the
    whole point of pinning the skip's SCOPE is that it covers BOTH non-application types, not
    just the one that happened to get exercised first: a Gateway Load Balancer has no redirect
    or fixed-response listener action either, so zero target groups means genuinely idle."""
    gwlb = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/gwy/my-gwlb/abc"
    elbv2 = _FakeELBv2(
        lbs=[_lb(arn=gwlb, name="my-gwlb", lb_type="gateway")],
        target_groups={gwlb: []},
        health={},
    )
    findings = scan_idle_load_balancers("us-east-1", elbv2)
    assert len(findings) == 1
    assert findings[0].resource.ids == [gwlb]
