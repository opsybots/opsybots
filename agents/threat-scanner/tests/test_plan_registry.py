# SPDX-License-Identifier: Apache-2.0
import boto3

from opsybots_agents.scanning import run_scan
from threat_scanner.runner import PlannedScan, _build_plan


def _session():
    return boto3.Session(region_name="us-east-1")


def test_plan_has_the_three_lenses():
    names = {s.name for s in _build_plan("us-east-1", _session())}
    assert names == {"guardduty_threats", "inspector_vulnerabilities", "securityhub_controls"}


def test_every_scanner_declares_a_valid_domain():
    valid = {"threats", "vulnerabilities", "controls"}
    for s in _build_plan("us-east-1", _session()):
        assert s.domain in valid, s.name


def test_run_one_tags_findings_with_domain():
    from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource

    f = Finding(
        finding_id="x",
        severity="low",
        title="t",
        description="d",
        resource=Resource(type="aws:x:y", ids=["a"], region="us-east-1"),
        evidence=Evidence(query="q", raw={}),
        recommendation=Recommendation(
            summary="s",
            estimated_impact_usd_monthly=None,
            confidence="high",
            action_type="manual_review",
        ),
        tags=["existing"],
    )
    res = run_scan(PlannedScan("x", "threats", lambda: [f]))
    assert "domain:threats" in res.findings[0].tags
    assert "existing" in res.findings[0].tags
