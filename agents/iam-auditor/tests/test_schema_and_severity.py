# SPDX-License-Identifier: BUSL-1.1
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
from iam_auditor.severity import (
    bump_severity,
    bump_severity_for_compliance_signal,
    severity_for_key_age,
    severity_for_stale_role,
    severity_for_stale_user,
)


def test_compliance_bump_caps_at_critical():
    # IAM auditor caps at critical, NOT high (unlike Cost Watchdog)
    assert bump_severity_for_compliance_signal("info") == "low"
    assert bump_severity_for_compliance_signal("low") == "medium"
    assert bump_severity_for_compliance_signal("medium") == "high"
    assert bump_severity_for_compliance_signal("high") == "critical"
    assert bump_severity_for_compliance_signal("critical") == "critical"


def test_bump_severity_with_explicit_cap():
    assert bump_severity("info", 2) == "medium"
    assert bump_severity("high", 3) == "critical"
    assert bump_severity("medium", 1, cap="high") == "high"
    assert bump_severity("high", 1, cap="high") == "high"


def test_key_age_rubric():
    # Non-admin: 180-364d = low, 365-729d = medium, 730+ = high
    assert severity_for_key_age(89) == "info"
    assert severity_for_key_age(180) == "low"
    assert severity_for_key_age(365) == "medium"
    assert severity_for_key_age(730) == "high"
    # Admin: bumped one tier
    assert severity_for_key_age(180, on_admin_principal=True) == "medium"
    assert severity_for_key_age(365, on_admin_principal=True) == "high"
    assert severity_for_key_age(730, on_admin_principal=True) == "critical"


def test_stale_user_rubric():
    # Non-admin: 90-179d = low, 180-364d = low, 365+ = medium
    assert severity_for_stale_user(30) == "info"
    assert severity_for_stale_user(95) == "low"
    assert severity_for_stale_user(180) == "low"
    assert severity_for_stale_user(364) == "low"
    assert severity_for_stale_user(365) == "medium"
    # Admin: 180-364d = medium, 365+ = high
    assert severity_for_stale_user(95, has_admin=True) == "low"
    assert severity_for_stale_user(180, has_admin=True) == "medium"
    assert severity_for_stale_user(365, has_admin=True) == "high"
    # never-logged-in (None) treated as very stale
    assert severity_for_stale_user(None) == "medium"
    assert severity_for_stale_user(None, has_admin=True) == "high"


def test_stale_role_rubric():
    assert severity_for_stale_role(30) == "info"
    assert severity_for_stale_role(180) == "low"
    assert severity_for_stale_role(365) == "medium"
    assert severity_for_stale_role(90, has_admin=True) == "high"
    assert severity_for_stale_role(None, has_admin=True) == "high"


def test_severity_counts_from_findings():
    findings = [_sample_finding("medium"), _sample_finding("high"), _sample_finding("medium")]
    counts = SeverityCounts.from_findings(findings)
    assert counts.medium == 2
    assert counts.high == 1
    assert counts.critical == 0


def _sample_finding(severity="medium") -> Finding:
    return Finding(
        finding_id="iam-001",
        severity=severity,
        title="Stale IAM user",
        description="...",
        resource=Resource(type="aws:iam:user", ids=["aballi"], region=None),
        evidence=Evidence(query="credential_report", raw=None),
        recommendation=Recommendation(
            summary="Disable console access",
            estimated_impact_usd_monthly=None,
            confidence="high",
            action_type="manual_review",
        ),
        tags=["iam", "users", "stale"],
    )


def test_agent_run_round_trip():
    findings = [_sample_finding()]
    run = AgentRun(
        agent_id="iam-auditor",
        agent_version="0.1.0",
        run_id="01J000000000000000000000A0",
        run_started_at=datetime(2026, 5, 4, tzinfo=timezone.utc),
        run_completed_at=datetime(2026, 5, 4, 0, 1, tzinfo=timezone.utc),
        run_status="success",
        scope=Scope(aws_account_id="123456789012", aws_region="us-east-1", environment="prod"),
        summary=RunSummary(
            findings_count=1,
            severity_counts=SeverityCounts.from_findings(findings),
            headline="1 medium IAM finding",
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
        Resource(type="aws:iam:user", ids=["x"], region=None, extra="nope")  # type: ignore
