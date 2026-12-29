# SPDX-License-Identifier: Apache-2.0
"""OpsyBots' own functions move to a newer runtime in a release, so the customer is never told to
migrate them. Once AWS's date has passed, an install that is behind is a real problem."""

from datetime import date, datetime, timezone

import boto3
from botocore.exceptions import ClientError

from opsybots_agents.own_resources import OwnResources
from opsybots_agents.refusals import capture_refusals
from opsybots_agents.severity import SEVERITY_CEILING_KEY
from sunset_scanner import runner, scanners
from sunset_scanner.runner import _fold_health_duplicates
from sunset_scanner.scanners.maintenance import scan_aws_health_deprecations
from sunset_scanner.scanners.runtime import scan_lambda_runtimes

ACCT = "111122223333"
DASH = f"arn:aws:iam::{ACCT}:role/ops-dashboard"
OWN = OwnResources(ACCT, "acme", DASH)
RETIRES = date(2028, 10, 31)
TABLE = {"python3.12": RETIRES}
BEFORE, AFTER = date(2028, 9, 1), date(2028, 11, 5)
THEIRS_ID = "sun-lambda-runtime-python3.12-us-east-1"
OURS_ID = "sun-lambda-runtime-opsybots-python3.12-us-east-1"
CODE = "AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT"


class _Lambda:
    def __init__(self, names):
        self._names = names

    def get_paginator(self, name):
        return self

    def paginate(self, **kwargs):
        yield {"Functions": [{"FunctionName": n, "Runtime": "python3.12"} for n in self._names]}


def _runtimes(names, now, own=OWN):
    found = scan_lambda_runtimes("us-east-1", _Lambda(names), now=now, table=TABLE, own=own)
    return {f.finding_id: f for f in found}


def test_own_functions_are_apart_from_the_customers():
    found = _runtimes(["orders", "acme-iam-auditor", "ops-dashboard-web"], BEFORE)
    assert found[THEIRS_ID].resource.ids == ["orders"]
    assert found[THEIRS_ID].title.startswith("1 Lambda function(s)")
    assert found[THEIRS_ID].evidence.raw["functions"] == ["orders"]
    assert found[OURS_ID].resource.ids == ["acme-iam-auditor", "ops-dashboard-web"]


def test_before_the_date_there_is_nothing_for_the_customer_to_do():
    ours = _runtimes(["acme-iam-auditor"], BEFORE)[OURS_ID]
    assert (ours.severity, ours.metadata[SEVERITY_CEILING_KEY]) == ("info", "info")
    assert ours.recommendation.action_type == "informational"
    # `forced` puts a finding in the headline's count of actions with a deadline.
    assert ours.metadata["forced"] is False
    headline = runner._compose_headline([ours], "us-east-1", None)
    assert "0 forced within 90 days" in headline


def test_after_the_date_an_install_that_is_behind_is_a_real_problem():
    ours = _runtimes(["acme-iam-auditor"], AFTER)[OURS_ID]
    assert ours.severity == "critical"
    assert SEVERITY_CEILING_KEY not in ours.metadata
    assert ours.metadata["forced"] is True
    assert ours.recommendation.action_type == "manual_review"
    assert "Update OpsyBots" in ours.recommendation.summary


def test_with_nothing_set_every_function_is_the_customers():
    found = _runtimes(["acme-iam-auditor"], BEFORE, OwnResources(ACCT))
    assert list(found) == [THEIRS_ID]


def _fn(name):
    return f"arn:aws:lambda:us-east-1:{ACCT}:function:{name}"


class _Health:
    def __init__(self, entities, service="LAMBDA", code=CODE, refused=False):
        self._entities = entities
        self._refused = refused
        self._event = {
            "arn": "arn:aws:health:us-east-1::event/x",
            "eventTypeCode": code,
            "service": service,
            "startTime": datetime(2028, 10, 31, tzinfo=timezone.utc),
        }

    def get_paginator(self, name):
        event, entities, refused = self._event, self._entities, self._refused

        class _P:
            def paginate(self, **kwargs):
                if name == "describe_events":
                    yield {"events": [event]}
                else:
                    yield {
                        "entities": [{"eventArn": event["arn"], "entityValue": e} for e in entities]
                    }
                    if refused:
                        error = {"Error": {"Code": "AccessDeniedException"}}
                        raise ClientError(error, "DescribeAffectedEntities")

        return _P()

    def describe_event_details(self, eventArns):
        return {"successfulSet": []}


def _health(entities, now, own=OWN, **kwargs):
    return scan_aws_health_deprecations(_Health(entities, **kwargs), now=now, own=own)


def test_a_notice_about_only_own_functions_is_information_until_its_date():
    (ours,) = _health([_fn("acme-iam-auditor"), _fn("ops-dashboard-web:3")], BEFORE)
    assert ours.finding_id.startswith("sun-health-opsybots-")
    assert (ours.severity, ours.metadata[SEVERITY_CEILING_KEY]) == ("info", "info")
    assert ours.metadata["forced"] is False
    (late,) = _health([_fn("acme-iam-auditor")], AFTER)
    assert (late.severity, late.metadata["forced"]) == ("critical", True)
    assert SEVERITY_CEILING_KEY not in late.metadata
    assert "Update OpsyBots" in late.recommendation.summary


def test_a_notice_about_both_names_only_the_customers_in_theirs():
    ours, theirs = _health([_fn("orders"), _fn("acme-iam-auditor")], BEFORE)
    assert theirs.resource.ids == [_fn("orders")]
    assert "It affects 1 resource(s)" in theirs.description
    assert theirs.evidence.raw["entity_count"] == 1
    assert theirs.severity == "high"
    assert ours.resource.ids == [_fn("acme-iam-auditor")]


def test_a_notice_whose_list_was_not_read_to_the_end_is_the_customers():
    """The rest of the list could be the customer's functions."""
    with capture_refusals():
        (notice,) = _health([_fn("acme-iam-auditor")], BEFORE, refused=True)
    assert "entities-unresolved" in notice.tags
    assert (notice.severity, "opsybots" in notice.tags) == ("high", False)


def test_an_account_notice_is_unchanged():
    (notice,) = _health([ACCT], BEFORE)
    assert "account-notice" in notice.tags


def test_a_notice_is_folded_only_onto_the_finding_about_the_same_functions():
    """AWS Health also names functions in Regions this run did not list. A notice about the
    customer's functions must never disappear into the finding about ours."""
    ours = _runtimes(["acme-iam-auditor"], BEFORE)[OURS_ID]
    ours_notice, theirs_notice = _health([_fn("orders"), _fn("acme-iam-auditor")], BEFORE)
    kept = _fold_health_duplicates([ours, theirs_notice, ours_notice])
    assert [f.finding_id for f in kept] == [OURS_ID, theirs_notice.finding_id]
    assert kept[0].metadata["aws_health_event"] == CODE
    assert "aws_health_event" not in kept[1].metadata

    theirs = _runtimes(["orders"], BEFORE)[THEIRS_ID]
    kept = _fold_health_duplicates([theirs, theirs_notice, ours_notice])
    assert [f.finding_id for f in kept] == [THEIRS_ID, ours_notice.finding_id]


def test_the_plan_tells_both_checks_what_opsybots_created(monkeypatch):
    seen = {}
    monkeypatch.setattr(
        scanners, "scan_lambda_runtimes", lambda region, c, own: seen.update(runtimes=own) or []
    )
    monkeypatch.setattr(
        scanners, "scan_aws_health_deprecations", lambda c, own: seen.update(health=own) or []
    )
    monkeypatch.setenv("RESOURCE_PREFIX", "acme")
    monkeypatch.setenv("DASHBOARD_PRINCIPAL_ARN", DASH)
    plan = runner._build_plan("us-east-1", boto3.Session(region_name="us-east-1"), account_id=ACCT)
    for p in plan:
        if p.name in ("lambda_runtimes", "aws_health_deprecations"):
            p.fn()
    assert seen == {"runtimes": OWN, "health": OWN}


def test_the_run_passes_its_plan_the_account_it_scans(monkeypatch):
    seen = {}
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: seen.update(k) or [])
    runner.run_region(ACCT, "us-east-1", use_llm=False, session=object())
    assert seen == {"account_id": ACCT}
