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
    """The BASE, which the admin compliance signal raises in code (test_fallback_grades.py)."""
    assert severity_for_key_age(179) == "info"
    # Non-admin: medium at any age past 180 days.
    assert severity_for_key_age(180) == "medium"
    assert severity_for_key_age(365) == "medium"
    assert severity_for_key_age(730) == "medium"
    # Admin: medium to 365 days, high from there.
    assert severity_for_key_age(180, on_admin_principal=True) == "medium"
    assert severity_for_key_age(364, on_admin_principal=True) == "medium"
    assert severity_for_key_age(365, on_admin_principal=True) == "high"
    assert severity_for_key_age(730, on_admin_principal=True) == "high"


def test_stale_user_rubric():
    """By admin power, not by age: medium without it, critical with it, from the 90th day."""
    assert severity_for_stale_user(89) == "info"
    for days in (90, 180, 364, 365, None):
        assert severity_for_stale_user(days) == "medium"
        assert severity_for_stale_user(days, has_admin=True) == "critical"
    assert severity_for_stale_user(89, has_admin=True) == "info"


def test_stale_role_rubric():
    """Medium past 180 days, admin-equivalent or not: admin-ness is the compliance signal."""
    assert severity_for_stale_role(179) == "info"
    assert severity_for_stale_role(180) == "medium"
    assert severity_for_stale_role(365) == "medium"
    # Never used and no CreateDate to age it from: treated as very stale.
    assert severity_for_stale_role(None) == "medium"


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
