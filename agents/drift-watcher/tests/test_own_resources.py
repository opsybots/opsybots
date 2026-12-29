# SPDX-License-Identifier: Apache-2.0
"""What an OpsyBots install or update adds and removes is apart from the customer's own changes."""

import json

from botocore.exceptions import ClientError

from drift_watcher.inventory import enumerate_resources, own_arns
from drift_watcher.runner import run_region
from drift_watcher.snapshot import read_snapshot, snapshot_key, write_snapshot
from opsybots_agents.own_resources import OwnResources

ACCT = "111122223333"
DASH = f"arn:aws:iam::{ACCT}:role/ops-dashboard"
OWN = OwnResources(ACCT, "acme", DASH)
REGION = "us-east-1"


def _arn(service, rest):
    return f"arn:aws:{service}:{REGION}:{ACCT}:{rest}"


def _stack(name):
    return _arn("cloudformation", f"stack/{name}/0a1b2c3d")


WEB = _arn("lambda", "function:ops-dashboard-web")
AGENT = _arn("lambda", "function:acme-iam-auditor")
DATABASE = _arn("dsql", "cluster/35ufawptkmxay6re7n6ouyzlje")
RULE = _arn("events", "rule/acme-iam-auditor-weekly")
ORDERS = _arn("lambda", "function:acme-orders")
QUEUE = _arn("sqs", "orders")


class _Tagging:
    """`resources` is ARN to the CloudFormation stack that made it, or None."""

    def __init__(self, resources):
        self._resources = resources

    def get_paginator(self, name):
        return self

    def paginate(self, **kwargs):
        yield {
            "ResourceTagMappingList": [
                {
                    "ResourceARN": arn,
                    "Tags": [{"Key": "aws:cloudformation:stack-id", "Value": s}] if s else [],
                }
                for arn, s in self._resources.items()
            ]
        }


class _S3:
    def __init__(self):
        self.store = {}

    def get_object(self, Bucket, Key):
        if Key not in self.store:
            raise ClientError({"Error": {"Code": "NoSuchKey"}}, "GetObject")
        body = self.store[Key]
        return {"Body": type("B", (), {"read": lambda s: body})()}

    def put_object(self, **kwargs):
        self.store[kwargs["Key"]] = kwargs["Body"]


INSTALL = {
    WEB: _stack("dash"),
    DATABASE: _stack("dash"),
    AGENT: _stack("agents"),
    RULE: _stack("agents"),
    # A stack is listed only when it has tags of its own, and none of them names a stack.
    _stack("dash"): None,
}
THEIRS = {ORDERS: _stack("shop"), QUEUE: None, _stack("shop"): None}


def test_everything_in_the_stack_that_made_an_own_function_is_own():
    """A database has a generated name, so only its stack says who made it."""
    resources = enumerate_resources(REGION, _Tagging({**INSTALL, **THEIRS}))
    assert own_arns(resources, OWN) == set(INSTALL)


def test_an_own_function_with_no_stack_tag_claims_nothing_else():
    resources = enumerate_resources(REGION, _Tagging({AGENT: None, **THEIRS}))
    assert own_arns(resources, OWN) == {AGENT}


def test_with_nothing_set_nothing_is_own():
    resources = enumerate_resources(REGION, _Tagging({**INSTALL, **THEIRS}))
    assert own_arns(resources, OwnResources(ACCT)) == set()


def _run(monkeypatch, s3, resources):
    monkeypatch.setenv("RESOURCE_PREFIX", "acme")
    monkeypatch.setenv("DASHBOARD_PRINCIPAL_ARN", DASH)
    run, errors = run_region(
        ACCT, REGION, findings_bucket="b", session=object(), tagging=_Tagging(resources), s3=s3
    )
    assert errors == []
    return run, {f.finding_id: f for f in run.findings}


def test_an_install_is_one_finding_and_not_the_accounts_drift(monkeypatch):
    s3 = _S3()
    _run(monkeypatch, s3, {QUEUE: None})
    run, found = _run(monkeypatch, s3, {**INSTALL, **THEIRS})
    assert set(found) == {
        "drift-added-lambda-function-us-east-1",
        "drift-added-cloudformation-stack-us-east-1",
        "drift-opsybots-added-us-east-1",
    }
    assert found["drift-added-lambda-function-us-east-1"].resource.ids == [ORDERS]
    ours = found["drift-opsybots-added-us-east-1"]
    assert ours.resource.ids == sorted(INSTALL)
    assert (ours.severity, "opsybots" in ours.tags) == ("info", True)
    # The name and the stack are all there is to go by, so it also says what to do if they mislead.
    assert "Otherwise, look in CloudTrail for who created them." in ours.recommendation.summary
    assert run.summary.headline == "2 resource(s) appeared, 0 disappeared in us-east-1"


def test_what_an_uninstall_removes_is_known_from_the_last_snapshot(monkeypatch):
    s3 = _S3()
    _run(monkeypatch, s3, {**INSTALL, **THEIRS})
    run, found = _run(
        monkeypatch, s3, {AGENT: _stack("agents"), RULE: _stack("agents"), QUEUE: None}
    )
    assert found["drift-removed-us-east-1"].resource.ids == [_stack("shop"), ORDERS]
    ours = found["drift-opsybots-removed-us-east-1"]
    assert ours.resource.ids == sorted([WEB, DATABASE, _stack("dash")])
    assert run.summary.headline == "0 resource(s) appeared, 2 disappeared in us-east-1"


def test_when_only_opsybots_changed_the_headline_says_so(monkeypatch):
    s3 = _S3()
    _run(monkeypatch, s3, THEIRS)
    run, _ = _run(monkeypatch, s3, {**INSTALL, **THEIRS})
    assert run.summary.headline == "Only OpsyBots' own resources changed in us-east-1"


def test_a_snapshot_from_an_earlier_version_still_reads(monkeypatch):
    """It has no list of ours, so what is gone is known by its name alone."""
    s3 = _S3()
    s3.store[snapshot_key(ACCT, REGION)] = json.dumps(
        {"resource_arns": [WEB, DATABASE, QUEUE]}
    ).encode()
    _, found = _run(monkeypatch, s3, {QUEUE: None})
    assert found["drift-opsybots-removed-us-east-1"].resource.ids == [WEB]
    assert found["drift-removed-us-east-1"].resource.ids == [DATABASE]


def test_the_snapshot_keeps_the_list_of_ours():
    s3 = _S3()
    write_snapshot("b", ACCT, REGION, {WEB, QUEUE}, "2026-12-28T00:00:00Z", s3, own={WEB})
    snapshot = read_snapshot("b", ACCT, REGION, s3)
    assert (snapshot.arns, snapshot.own) == ({WEB, QUEUE}, {WEB})
