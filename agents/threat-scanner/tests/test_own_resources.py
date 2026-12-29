# SPDX-License-Identifier: Apache-2.0
"""What Inspector and Security Hub say about OpsyBots' own resources is kept apart from the
customer's, and stays a real finding when it is a real problem."""

import boto3
import pytest

from opsybots_agents.own_resources import ASSETS_BUCKET_TAG, OwnResources
from opsybots_agents.severity import SEVERITY_CEILING_KEY
from threat_scanner import runner, scanners
from threat_scanner.scanners import controls
from threat_scanner.scanners.controls import scan_securityhub_controls
from threat_scanner.scanners.vulnerabilities import scan_inspector_vulnerabilities

ACCT = "111122223333"
DASH = f"arn:aws:iam::{ACCT}:role/ops-dashboard"
OWN = OwnResources(ACCT, "acme", DASH)
VULN_ID = "threat-vuln-lambda-opsybots-us-east-1"
CONTROL_ID = "threat-control-minor-opsybots-us-east-1"


def _row(name, critical=0, high=0, medium=0):
    counts = {"critical": critical, "high": high, "medium": medium}
    return {"functionName": name, "severityCounts": {**counts, "all": sum(counts.values())}}


class _Inspector:
    def __init__(self, functions, layers=()):
        total = {k: sum(f["severityCounts"][k] for f in functions) for k in ("critical", "high")}
        total["all"] = sum(f["severityCounts"]["all"] for f in functions)
        total["medium"] = sum(f["severityCounts"]["medium"] for f in functions)
        self._rows = {
            "AWS_LAMBDA_FUNCTION": functions,
            "LAMBDA_LAYER": list(layers),
            "ACCOUNT": [{"severityCounts": total}],
        }

    def batch_get_account_status(self):
        return {"accounts": [{"state": {"status": "ENABLED"}}]}

    def list_finding_aggregations(self, aggregationType, **kwargs):
        return {"responses": [{"x": r} for r in self._rows.get(aggregationType, [])]}


def _vulns(functions, own=OWN, layers=()):
    found = scan_inspector_vulnerabilities("us-east-1", _Inspector(functions, layers), own)
    return {f.finding_id: f for f in found}


def test_own_functions_are_one_finding_apart_from_the_customers():
    found = _vulns(
        [
            _row("orders", high=2),
            _row("acme-iam-auditor", medium=1),
            _row("ops-dashboard-web", medium=5),
            _row("billing", medium=1),
        ]
    )
    ours = found.pop(VULN_ID)
    assert ours.resource.ids == ["acme-iam-auditor", "ops-dashboard-web"]
    assert (ours.severity, ours.metadata[SEVERITY_CEILING_KEY]) == ("info", "info")
    assert ours.evidence.raw == {"critical": 0, "high": 0, "medium": 6, "all": 6, "functions": 2}
    assert found["threat-vuln-minor-lambda-us-east-1"].resource.ids == ["billing"]
    assert [f.resource.ids for f in found.values() if "summary" not in f.tags] == [["orders"]]
    # Every count was read, so the account total still adds up.
    assert "threat-vuln-reconciliation-us-east-1" not in found


@pytest.mark.parametrize("counts, grade", [({"critical": 1}, "high"), ({"high": 1}, "medium")])
def test_a_critical_or_high_one_is_graded_like_anyones_and_says_to_update(counts, grade):
    ours = _vulns([_row("ops-dashboard-web", **counts, medium=4)])[VULN_ID]
    theirs = _vulns([_row("orders", **counts, medium=4)])
    assert [f.severity for f in theirs.values()] == [grade]
    assert ours.severity == grade
    assert SEVERITY_CEILING_KEY not in (ours.metadata or {})
    assert ours.recommendation.action_type == "manual_review"
    assert "Update OpsyBots" in ours.recommendation.summary


def test_an_own_function_is_not_counted_in_a_layer_it_shares():
    layer = "arn:aws:lambda:us-east-1:444455556666:layer:tracing:4"
    rows = [_row("orders", high=2), _row("acme-iam-auditor", high=1)]
    found = _vulns(rows, layers=[{**r, "layerArn": layer} for r in rows])
    (shared,) = [f for f in found.values() if layer in f.title]
    assert shared.resource.ids == ["orders"]
    assert shared.evidence.raw["high"] == 2


def test_with_nothing_set_every_function_is_the_customers():
    assert VULN_ID not in _vulns([_row("acme-iam-auditor", high=3)], OwnResources(ACCT))


def _control(cid, label, *resources):
    return {
        "Compliance": {"SecurityControlId": cid, "Status": "FAILED"},
        "Severity": {"Label": label},
        "Title": f"{cid} title",
        "Resources": [r if isinstance(r, dict) else {"Id": r} for r in resources],
    }


class _SecurityHub:
    def __init__(self, findings):
        self._findings = findings

    def describe_hub(self):
        return {}

    def get_paginator(self, name):
        return self

    def paginate(self, **kwargs):
        yield {"Findings": self._findings}


def _controls(findings, own=OWN):
    found = scan_securityhub_controls("us-east-1", _SecurityHub(findings), own)
    return {f.finding_id: f for f in found}


def _fn(name, account=ACCT):
    return f"arn:aws:lambda:us-east-1:{account}:function:{name}"


def test_a_minor_control_that_fails_only_on_own_resources_is_apart():
    key, value = ASSETS_BUCKET_TAG
    assets = {"Id": "arn:aws:s3:::dash-assetsbucket-a1", "Tags": {key: value}}
    found = _controls(
        [
            _control("Lambda.3", "LOW", _fn("acme-iam-auditor")),
            _control("Lambda.3", "LOW", _fn("ops-dashboard-web")),
            _control("S3.9", "MEDIUM", assets),
            _control("EC2.2", "LOW", "arn:aws:ec2:us-east-1:111122223333:security-group/sg-1"),
        ]
    )
    theirs, ours = found["threat-control-minor-us-east-1"], found[CONTROL_ID]
    assert theirs.resource.ids == ["EC2.2"]
    # The medium one was ours, so it no longer raises the customer's grade.
    assert theirs.severity == "low"
    assert theirs.evidence.raw == {"controls": 1, "by_severity": {"medium": 0, "low": 1}}
    assert ours.resource.ids == ["Lambda.3", "S3.9"]
    assert (ours.severity, ours.metadata[SEVERITY_CEILING_KEY]) == ("info", "info")


def test_a_control_that_also_fails_on_the_customers_resource_is_theirs():
    found = _controls([_control("Lambda.3", "LOW", _fn("acme-iam-auditor"), _fn("orders"))])
    assert list(found) == ["threat-control-minor-us-east-1"]


@pytest.mark.parametrize("resources", [[], [_fn("acme-iam-auditor", "444455556666")]])
def test_a_control_with_no_resource_or_another_accounts_is_the_customers(resources):
    assert CONTROL_ID not in _controls([_control("Lambda.3", "LOW", *resources)])


@pytest.mark.parametrize("label", ["HIGH", "CRITICAL"])
def test_a_serious_control_on_an_own_resource_is_a_gap_like_any_other(label):
    (finding,) = _controls([_control("S3.8", label, "arn:aws:s3:::acme-agent-findings")]).values()
    assert finding.severity == label.lower()
    assert "opsybots" not in finding.finding_id


def test_nothing_is_called_ours_alone_when_not_every_failure_was_read(monkeypatch):
    monkeypatch.setattr(controls, "_CAP", 1)
    failing = [_control("Lambda.3", "LOW", _fn("acme-iam-auditor")) for _ in range(3)]
    assert CONTROL_ID not in _controls(failing)


def test_the_plan_tells_both_checks_what_opsybots_created(monkeypatch):
    seen = []
    for scan in ("scan_inspector_vulnerabilities", "scan_securityhub_controls"):
        monkeypatch.setattr(scanners, scan, lambda region, client, own: seen.append(own) or [])
    monkeypatch.setenv("RESOURCE_PREFIX", "acme")
    monkeypatch.setenv("DASHBOARD_PRINCIPAL_ARN", DASH)
    plan = runner._build_plan("us-east-1", boto3.Session(region_name="us-east-1"), account_id=ACCT)
    for p in plan:
        if p.name != "guardduty_threats":
            p.fn()
    assert seen == [OWN, OWN]


def test_the_run_passes_its_plan_the_account_it_scans(monkeypatch):
    seen = {}
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: seen.update(k) or [])
    runner.run_region(ACCT, "us-east-1", use_llm=False, session=object())
    assert seen == {"account_id": ACCT}
