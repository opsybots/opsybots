# SPDX-License-Identifier: Apache-2.0
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from opsybots_agents.schema import (
    AgentRun,
    Evidence,
    Finding,
    Recommendation,
    Resource,
    RunMetrics,
    RunSummary,
    Scope,
    SeverityCounts,
)
from cost_watchdog.scanners import scan_quicksight_user_inventory
from cost_watchdog.severity import bump_severity_for_compliance_signal, severity_from_active_waste


def test_severity_rubric_boundaries():
    # Capped at high: no cost finding is critical-tier (#300). The docstring claimed this while
    # the top band returned critical above $500/mo, so the claim was false for any single waste
    # item over that line. Severity is ONE scale across all nine agents, and ranking "$600/mo of
    # waste" above a public snapshot in the same sorted list is not the product's call to make.
    assert severity_from_active_waste(100_000) == "high"
    assert severity_from_active_waste(501) == "high"
    assert severity_from_active_waste(500) == "high"
    assert severity_from_active_waste(100) == "high"
    assert severity_from_active_waste(99.99) == "medium"
    assert severity_from_active_waste(25) == "medium"
    assert severity_from_active_waste(24.99) == "low"
    assert severity_from_active_waste(0.01) == "low"
    assert severity_from_active_waste(0) == "info"


def test_compliance_bump_caps_at_high():
    assert bump_severity_for_compliance_signal("info") == "low"
    assert bump_severity_for_compliance_signal("low") == "medium"
    assert bump_severity_for_compliance_signal("medium") == "high"
    assert bump_severity_for_compliance_signal("high") == "high"
    assert bump_severity_for_compliance_signal("critical") == "high"


def _sample_finding(severity="medium") -> Finding:
    return Finding(
        finding_id="cw-001",
        severity=severity,
        title="Unattached EBS volume",
        description="...",
        resource=Resource(type="aws:ec2:volume", ids=["vol-abc"], region="sa-east-1"),
        evidence=Evidence(query="describe-volumes", raw=None),
        recommendation=Recommendation(
            summary="Delete or snapshot+delete",
            estimated_impact_usd_monthly=-86,
            confidence="high",
            action_type="manual_review",
        ),
        tags=["waste", "ebs"],
    )


def test_severity_counts_from_findings():
    findings = [_sample_finding("medium"), _sample_finding("high"), _sample_finding("medium")]
    counts = SeverityCounts.from_findings(findings)
    assert counts.medium == 2
    assert counts.high == 1
    assert counts.critical == 0


def test_agent_run_round_trip():
    findings = [_sample_finding()]
    run = AgentRun(
        agent_id="cost-watchdog",
        agent_version="0.1.0",
        run_id="01J000000000000000000000A0",
        run_started_at=datetime(2026, 5, 1, tzinfo=timezone.utc),
        run_completed_at=datetime(2026, 5, 1, 0, 1, tzinfo=timezone.utc),
        run_status="success",
        scope=Scope(aws_account_id="123456789012", aws_region="sa-east-1", environment="prod"),
        summary=RunSummary(
            findings_count=1,
            severity_counts=SeverityCounts.from_findings(findings),
            headline="1 medium-severity finding",
        ),
        metrics=RunMetrics(
            tokens_input=100, tokens_output=50, model_cost_usd=0.001, duration_seconds=1.0
        ),
        findings=findings,
    )
    assert run.schema_version == "1.0"
    payload = run.model_dump_json()
    AgentRun.model_validate_json(payload)


def test_extra_fields_forbidden():
    with pytest.raises(ValidationError):
        Resource(type="aws:ec2:volume", ids=["vol-abc"], region="us-east-1", extra="nope")  # type: ignore


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeQuickSight:
    def __init__(self, users):
        self._users = users

    def get_paginator(self, name):
        assert name == "list_users"
        return _FakePaginator([{"UserList": self._users}])


def test_quicksight_user_inventory_omits_email_pii():
    # User emails must never reach evidence.raw (world-readable findings JSON).
    users = [
        {"UserName": "alice", "Role": "ADMIN", "Active": False, "Email": "alice@example.com"},
        {"UserName": "bob", "Role": "READER", "Active": True, "Email": "bob@example.com"},
    ]
    findings = scan_quicksight_user_inventory("123456789012", _FakeQuickSight(users))
    assert len(findings) == 1
    raw = findings[0].evidence.raw
    blob = repr(raw)
    assert "example.com" not in blob
    assert "Email" not in blob and "email" not in blob
    # The non-PII inventory dimensions are still present.
    assert raw["count_by_role"] == {"ADMIN": 1, "READER": 1}
    assert raw["inactive_authors_admins"] == [{"username": "alice", "role": "ADMIN"}]
    assert raw["sample_users"][0] == {"username": "alice", "role": "ADMIN", "active": False}
