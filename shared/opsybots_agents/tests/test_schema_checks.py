# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from opsybots_agents.schema import AgentRun, CheckResult


def minimal_run_kwargs() -> dict:
    """The smallest valid AgentRun, for tests about fields other than the run body."""
    t = datetime(2026, 9, 6, tzinfo=timezone.utc)
    return {
        "agent_id": "security-scanner",
        "agent_version": "0.32.0",
        "run_id": "01J0000000000000000000000",
        "run_started_at": t,
        "run_completed_at": t,
        "run_status": "success",
        "scope": {
            "aws_account_id": "000000000000",
            "aws_region": "us-east-1",
            "environment": "prod",
        },
        "summary": {
            "findings_count": 0,
            "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "headline": "No findings",
        },
        "metrics": {
            "tokens_input": 0,
            "tokens_output": 0,
            "model_cost_usd": 0.0,
            "duration_seconds": 1.0,
        },
        "findings": [],
    }


def test_check_result_defaults():
    c = CheckResult(name="cloudtrail_posture", status="pass")
    assert c.findings_count == 0
    assert c.worst_severity is None
    assert c.error_kind is None


def test_check_result_rejects_unknown_status():
    with pytest.raises(ValidationError):
        CheckResult(name="x", status="skipped")


def test_check_result_forbids_extra_fields():
    with pytest.raises(ValidationError):
        CheckResult(name="x", status="pass", message="boom")


def test_run_without_checks_stores_none_not_empty():
    """None means 'this run predates the feature'. It must never coerce to []."""
    run = AgentRun(**minimal_run_kwargs())
    assert run.checks is None


def test_run_can_store_an_empty_check_list():
    """[] means 'ran, has no plan' (drift-watcher). Distinct from None."""
    run = AgentRun(**minimal_run_kwargs(), checks=[])
    assert run.checks == []


def test_run_round_trips_checks_through_json():
    run = AgentRun(
        **minimal_run_kwargs(),
        checks=[
            CheckResult(
                name="sg_internet_exposure", status="fail", findings_count=2, worst_severity="high"
            )
        ],
    )
    again = AgentRun.model_validate_json(run.model_dump_json())
    assert again.checks is not None
    assert again.checks[0].name == "sg_internet_exposure"
    assert again.checks[0].worst_severity == "high"
