# SPDX-License-Identifier: Apache-2.0
"""What OpsyBots installed is reported apart from the customer's waste, and claims no saving."""

import boto3
import pytest

from cost_watchdog import reconcile, runner, scanners
from opsybots_agents import compute_optimizer as co
from opsybots_agents.own_resources import OwnResources
from opsybots_agents.severity import SEVERITY_CEILING_KEY

ACCT = "111122223333"
DASH = f"arn:aws:iam::{ACCT}:role/ops-dashboard"
OWN = OwnResources(ACCT, "acme", DASH)
GB = 1024**3
LEFT = ["/aws/lambda/acme-empty-findings-bucket", "/aws/lambda/acme-first-run-kickoff"]


class _Logs:
    def __init__(self, groups):
        self._groups = groups

    def get_paginator(self, name):
        assert name == "describe_log_groups"
        return self

    def paginate(self):
        yield {"logGroups": [{"logGroupName": n, "storedBytes": b} for n, b in self._groups]}


def _logs(groups, own=OWN):
    found = scanners.scan_log_groups_no_retention("us-east-1", _Logs(groups), own)
    return {f.finding_id: f for f in found}


def test_log_groups_an_earlier_version_left_are_not_the_customers_waste():
    found = _logs([("/app/orders", 500 * GB), (LEFT[0], 746), (LEFT[1], 2048)])
    theirs = found["cw-logs-no-retention-us-east-1"]
    ours = found["cw-logs-no-retention-opsybots-us-east-1"]
    assert theirs.resource.ids == ["/app/orders"]
    assert theirs.title.startswith("1 CloudWatch log group")
    assert theirs.evidence.raw["total_groups"] == 1
    assert ours.resource.ids == LEFT
    assert ours.severity == "info"
    assert ours.metadata[SEVERITY_CEILING_KEY] == "info"
    assert ours.recommendation.action_type == "informational"
    assert ours.recommendation.estimated_impact_usd_monthly == 0
    assert "2.7 KB" in ours.description
    assert ours.recommendation.warning == "Deleting a log group deletes the logs in it for good."


def test_an_account_with_only_those_log_groups_has_nothing_to_fix():
    assert list(_logs([(LEFT[0], 746)])) == ["cw-logs-no-retention-opsybots-us-east-1"]


def test_a_log_group_in_use_that_lost_its_retention_is_a_gap_like_any_other():
    """The template keeps these 30 days, so somebody changed it."""
    found = _logs([("/aws/lambda/acme-cost-watchdog", 5 * GB)])
    assert list(found) == ["cw-logs-no-retention-us-east-1"]


def test_with_nothing_set_every_log_group_is_the_customers():
    found = _logs([(LEFT[0], 746)], OwnResources(ACCT))
    assert found["cw-logs-no-retention-us-east-1"].resource.ids == [LEFT[0]]


def _lambda_arn(name):
    return f"arn:aws:lambda:us-east-1:{ACCT}:function:{name}"


def _over(name, savings):
    return co.RightsizingRec(
        resource_arn=_lambda_arn(name),
        resource_type="lambda",
        current_config="1024",
        recommended_config="512",
        direction="over",
        finding_reason="MemoryOverprovisioned",
        estimated_monthly_savings=savings,
        performance_risk=None,
        currency="USD",
    )


class _CO:
    def get_enrollment_status(self):
        return {"status": "Active"}


def _rightsizing(monkeypatch, recs, own=OWN):
    monkeypatch.setattr(co, "fetch_recommendations", lambda client, region: recs)
    return scanners.scan_compute_optimizer_rightsizing("us-east-1", _CO(), own)


def test_memory_opsybots_sets_is_not_the_customers_saving(monkeypatch):
    found = _rightsizing(
        monkeypatch,
        [_over("orders", 40.0), _over("acme-iam-auditor", 0.4), _over("ops-dashboard-web", 2.0)],
    )
    by_id = {f.finding_id: f for f in found}
    theirs = by_id["cw-co-rightsizing-lambda-us-east-1"]
    ours = by_id["cw-co-rightsizing-lambda-opsybots-us-east-1"]
    assert theirs.resource.ids == [_lambda_arn("orders")]
    assert theirs.recommendation.estimated_impact_usd_monthly == -40.0
    assert ours.resource.ids == [_lambda_arn("acme-iam-auditor"), _lambda_arn("ops-dashboard-web")]
    assert (ours.severity, ours.metadata[SEVERITY_CEILING_KEY]) == ("info", "info")
    assert ours.recommendation.estimated_impact_usd_monthly == 0
    assert "about $2.40 a month" in ours.description
    # The two never name the same function, so the step that removes repeats leaves both alone.
    assert reconcile.reconcile_compute_optimizer(found) == found


def test_an_account_whose_only_oversized_functions_are_opsybots_has_nothing_to_resize(monkeypatch):
    found = _rightsizing(monkeypatch, [_over("acme-iam-auditor", 0.4)])
    assert [f.finding_id for f in found] == ["cw-co-rightsizing-lambda-opsybots-us-east-1"]


@pytest.mark.parametrize(
    "scan, check",
    [
        ("scan_log_groups_no_retention", "logs_no_retention"),
        ("scan_compute_optimizer_rightsizing", "compute_optimizer_rightsizing"),
    ],
)
def test_the_plan_tells_both_checks_what_opsybots_created(monkeypatch, scan, check):
    seen = []
    monkeypatch.setattr(scanners, scan, lambda region, client, own: seen.append(own) or [])
    monkeypatch.setenv("RESOURCE_PREFIX", "acme")
    monkeypatch.setenv("DASHBOARD_PRINCIPAL_ARN", DASH)
    plan = runner._build_plan("us-east-1", boto3.Session(region_name="us-east-1"), ACCT)
    next(p for p in plan if p.name == check).fn()
    assert seen == [OWN]
